from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import (
    permission_required, user_passes_test,
)
from django.contrib.auth.models import Group
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Case, CharField, Count, Exists, F, Func, OrderBy, OuterRef, Q, Subquery, Value, When
from django.db.models.functions import Cast, Coalesce, Lower, NullIf
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.template.loader import render_to_string
from django.utils.translation import gettext_lazy as _

from allianceauth.groupmanagement.managers import GroupManager
from allianceauth.groupmanagement.models import GroupRequest, RequestLog
from allianceauth.services.hooks import get_extension_logger

from .models import GracePeriodRecord, MemberAuditResult, SmartGroup
from .tasks import run_smart_group_update

logger = get_extension_logger(__name__)

AUDIT_PAGE_SIZE = 50
AUDIT_RESULT_LABELS = {"pass": _("Pass"), "fail": _("Fail"), "unchecked": _("Not checked")}
AUDIT_CHECK_VALUES = {"pass": ("true", "1"), "fail": ("false", "0")}


class AuditCheckValue(Func):
    function = "JSON_EXTRACT"
    output_field = CharField()

    def __init__(self, filter_id):
        self.filter_key = str(filter_id)
        # A quoted numeric key addresses an object property, rather than an array position.
        super().__init__("checks", Value(f'$."{self.filter_key}".check'))

    def as_postgresql(self, compiler, connection, **extra_context):
        checks_sql, params = compiler.compile(self.get_source_expressions()[0])
        return f"JSONB_EXTRACT_PATH_TEXT({checks_sql}, %s, %s)", (*params, self.filter_key, "check")



def _log_request(group, requestor, actor, request_type, action):
    RequestLog.objects.create(
        request_type=request_type,
        requestor=requestor,
        group=group,
        action=action,
        request_actor=actor,
    )

@permission_required("securegroups.access_sec_group")
def groups_view(request):
    logger.debug("groups_view called by user %s" % request.user)
    usr_groups = request.user.groups.all()
    groups_qs = Group.objects.filter(
        Q(authgroup__states=request.user.profile.state) | Q(authgroup__states=None)
    )

    smart_groups_qs = SmartGroup.objects.filter(
        group__in=groups_qs, auto_group=False, enabled=True
    ).select_related(
        "group", "group__authgroup"
    ).order_by(
        'group__name'
    ).prefetch_related(
        'group__authgroup__group_leaders',
        'group__authgroup__group_leaders__profile__main_character',
        'group__authgroup__group_leader_groups')
    graces_qs = GracePeriodRecord.objects.filter(user=request.user, group__enabled=True).select_related(
        'group__group', 'grace_filter'
    )
    graces = {}
    pending_removals_by_group = {}
    for g in graces_qs:
        group_name = g.group.group.name
        group_id = g.group.group.id
        if group_name not in graces:
            graces[group_name] = []
        try:
            filter_desc = g.grace_filter.filter_object.description
        except Exception:
            filter_desc = ""
        graces[group_name].append(filter_desc)
        if group_id not in pending_removals_by_group:
            pending_removals_by_group[group_id] = {
                'group_name': group_name,
                'group_id': group_id,
                'expires': g.expires,
            }
        elif g.expires < pending_removals_by_group[group_id]['expires']:
            pending_removals_by_group[group_id]['expires'] = g.expires
    pending_removals = list(pending_removals_by_group.values())
    groups = []
    for smart_group in smart_groups_qs:
        group_request = GroupRequest.objects.filter(user=request.user).filter(
            group=smart_group.group
        )
        grace_msg = None
        if smart_group.group.name in graces and smart_group.group in usr_groups:
            grace_msg = "<br>".join(graces[smart_group.group.name])
        groups.append(
            {
                "smart_group": smart_group,
                "request": group_request[0] if group_request else None,
                "grace_msg": grace_msg
            }
        )

    count = 0
    perms = GroupManager.can_manage_groups(request.user)
    if perms:
        count = GroupManager.pending_requests_count_for_user(request.user)

    context = {"groups": groups, "req_count": count, "pending_removals": pending_removals}

    return render(request, "smartgroups/groups.html", context=context)


def auditable_smart_groups(user):
    if GroupManager.has_management_permission(user):
        groups = GroupManager.get_all_non_internal_groups()
    else:
        groups = GroupManager.get_group_leaders_groups(user)
    return SmartGroup.objects.filter(
        group__in=groups.exclude(authgroup__internal=True), enabled=True,
    ).select_related("group", "group__authgroup")


@permission_required("securegroups.audit_sec_group")
@user_passes_test(GroupManager.can_manage_groups)
def groups_manager_checks(request, sg_id=None, filter_id=None):
    if request.method != "POST":
        raise Http404("Does not exist")

    sg = get_object_or_404(auditable_smart_groups(request.user), pk=sg_id)
    fltr = get_object_or_404(sg.filters.only("pk"), pk=filter_id)
    user_ids = list(sg.group.user_set.values_list("pk", flat=True))
    saved_results = dict(MemberAuditResult.objects.filter(
        group=sg, user__groups=sg.group,
    ).values_list("user_id", "checks"))

    out = []
    for user_id in user_ids:
        result = saved_results.get(user_id, {}).get(str(fltr.pk), {})
        out.append({
            "uid": user_id, "fid": filter_id,
            "result": result.get("check"), "message": result.get("message", ""),
        })
    return JsonResponse(out, safe=False)


def audit_sort_columns(filters, requested_key, requested_direction):
    alphabetic = (("asc", _("A to Z"), "ascending"), ("desc", _("Z to A"), "descending"))
    pending = (("yes", _("Yes first"), "descending"), ("no", _("No first"), "ascending"))
    results = (("fail", _("Failures first"), "ascending"), ("pass", _("Passes first"), "descending"))
    options = {
        "user": (_("User"), alphabetic),
        "organization": (_("Organization"), alphabetic),
        "pending": (_("Pending removal"), pending),
    }
    options.update({
        str(fltr.pk): (getattr(fltr.filter_object, "description", None) or _("Smart filter"), results)
        for fltr in filters
    })

    explicit = requested_key in options
    active_key = requested_key if explicit else "user"
    active_label, (first, second) = options[active_key]
    if explicit and requested_direction == second[0]:
        current, alternative = second, first
    else:
        current, alternative = first, second

    active_sort = {
        "key": active_key, "label": active_label, "direction": current[0],
        "summary": current[1], "explicit": explicit,
    }
    columns = []
    for key, (label, (default, _alternative)) in options.items():
        active = key == active_key
        next_sort = alternative if active else default
        columns.append({
            "key": key, "label": label, "aria_sort": current[2] if active else "",
            "next_direction": next_sort[0], "next_label": next_sort[1],
        })
    return columns, active_sort


def saved_audit_check(smart_group, filter_id):
    return MemberAuditResult.objects.filter(group=smart_group, user_id=OuterRef("pk")).alias(
        check_value=Cast(AuditCheckValue(filter_id), CharField()),
    )


def filter_audit_members(users, smart_group, columns, params):
    controls = []
    for column in columns:
        key = column["key"]
        if not key.isdecimal():
            continue

        name = f"result_{key}"
        selected = params.get(name, "")
        if selected == "unchecked":
            known = saved_audit_check(smart_group, key).filter(
                check_value__in=AUDIT_CHECK_VALUES["pass"] + AUDIT_CHECK_VALUES["fail"],
            )
            users = users.filter(~Exists(known))
        elif selected in AUDIT_CHECK_VALUES:
            matching = saved_audit_check(smart_group, key).filter(check_value__in=AUDIT_CHECK_VALUES[selected])
            users = users.filter(Exists(matching))
        else:
            selected = ""
        controls.append({"name": name, "label": column["label"], "selected": selected})
    return users, controls


def order_audit_members(users, smart_group, sort):
    key, direction = sort["key"], sort["direction"]
    users = users.alias(audit_name=Lower(Coalesce(
        NullIf("profile__main_character__character_name", Value("")), "username",
    )))
    by_name = ("audit_name", "pk")

    if key == "user":
        return users.order_by("-audit_name" if direction == "desc" else "audit_name", "pk")
    if key == "organization":
        users = users.alias(
            audit_corporation=Lower(NullIf("profile__main_character__corporation_name", Value(""))),
            audit_alliance=Lower(NullIf("profile__main_character__alliance_name", Value(""))),
        )
        descending = direction == "desc"
        return users.order_by(
            OrderBy(F("audit_corporation"), descending=descending, nulls_last=True),
            OrderBy(F("audit_alliance"), descending=descending, nulls_last=True),
            *by_name,
        )
    if key == "pending":
        return users.order_by("-pending_removal" if direction == "yes" else "pending_removal", *by_name)

    first, second = (0, 1) if direction == "fail" else (1, 0)
    rank = Case(
        When(check_value__in=AUDIT_CHECK_VALUES["fail"], then=Value(first)),
        When(check_value__in=AUDIT_CHECK_VALUES["pass"], then=Value(second)),
        default=Value(2),
    )
    saved_rank = saved_audit_check(smart_group, key).annotate(rank=rank).values("rank")
    # Missing results and explicit nulls stay last in either direction.
    return users.alias(audit_rank=Coalesce(Subquery(saved_rank), Value(2))).order_by("audit_rank", *by_name)


@permission_required("securegroups.audit_sec_group")
@user_passes_test(GroupManager.can_manage_groups)
def groups_manager_view(request, sg_id=None):
    logger.debug("groups_manager_view called by user %s" % request.user)

    sg = get_object_or_404(auditable_smart_groups(request.user), pk=sg_id)
    filters = list(sg.filters.order_by("pk").prefetch_related("filter_object"))
    graces = GracePeriodRecord.objects.filter(group=sg, user_id=OuterRef("pk"))
    users = sg.group.user_set.select_related("profile__main_character").annotate(
        pending_removal=Exists(graces),
    )

    search = request.GET.get("q", "").strip()
    if search:
        users = users.filter(
            Q(username__icontains=search)
            | Q(profile__main_character__character_name__icontains=search)
            | Q(profile__main_character__corporation_name__icontains=search)
            | Q(profile__main_character__alliance_name__icontains=search)
        )

    pending = request.GET.get("pending", "")
    if pending in ("yes", "no"):
        users = users.filter(pending_removal=(pending == "yes"))

    columns, active_sort = audit_sort_columns(filters, request.GET.get("sort"), request.GET.get("direction"))
    users, result_controls = filter_audit_members(users, sg, columns, request.GET)
    users = order_audit_members(users, sg, active_sort)
    page = Paginator(users, AUDIT_PAGE_SIZE).get_page(request.GET.get("page"))
    members = list(page)
    saved_results = dict(MemberAuditResult.objects.filter(
        group=sg, user_id__in=[member.pk for member in members],
    ).values_list("user_id", "checks"))
    rows = [
        (member, [saved_results.get(member.pk, {}).get(str(fltr.pk)) for fltr in filters])
        for member in members
    ]

    context = {
        "sg": sg, "filters": filters, "rows": rows, "page_obj": page,
        "search": search, "pending": pending,
        "columns": columns, "active_sort": active_sort,
        "result_controls": result_controls, "result_labels": AUDIT_RESULT_LABELS,
        "active_filter_count": (
            int(bool(search)) + int(pending in ("yes", "no"))
            + sum(bool(control["selected"]) for control in result_controls)
        ),
    }

    return render(request, "smartgroups/audit.html", context=context)


@permission_required("securegroups.audit_sec_group")
@user_passes_test(GroupManager.can_manage_groups)
def groups_manager_list(request):
    logger.debug("groups_manager_list called by user %s" % request.user)

    smart_groups_qs = auditable_smart_groups(request.user).annotate(
        num_members=Count("group__user", distinct=True),
        pending_rem=Count("graceperiodrecord__user", distinct=True),
    ).order_by("group__name")

    context = {"sgs": smart_groups_qs}

    return render(request, "smartgroups/audit_list.html", context=context)


@permission_required("securegroups.access_sec_group")
def smart_group_run_check(request, group_id):
    try:
        smart_group = SmartGroup.objects.get(group__id=group_id)
        filters = smart_group.run_check_on_user(request.user)
        pass_checks = smart_group.process_checks(filters)
        ctx = {"filters": filters,
               "pass_checks": pass_checks, "group_id": group_id}
    except Exception as e:
        logger.error("Smart Group Failed to process!", exc_info=1)
        ctx = {
            "message": _("Running Group Check Failed, Please contact an Admin!") + "\n{}".format(e)
        }

    return HttpResponse(render_to_string("smartgroups/user_check.html", ctx, request=request))


@permission_required("securegroups.access_sec_group")
def smart_group_show_check(request, group_id):
    try:
        smart_group = SmartGroup.objects.get(group__id=group_id)
        filters = smart_group.run_check_on_user(request.user)
        pass_checks = smart_group.process_checks(filters)
        ctx = {"filters": filters,
               "pass_checks": pass_checks, "group_id": group_id}
    except Exception as e:
        logger.error("Smart Group Failed to process!", exc_info=1)
        ctx = {
            "message": _("Running Group Check Failed, Please contact an Admin!") + "\n{}".format(e)
        }

    return HttpResponse(render_to_string("smartgroups/show_check.html", ctx, request=request))


@permission_required("securegroups.audit_sec_group")
@user_passes_test(GroupManager.can_manage_groups)
def group_manual_refresh(request, sg_id=None):
    logger.debug("group_manual_refresh called by user %s" % request.user)
    sg = get_object_or_404(auditable_smart_groups(request.user), pk=sg_id)
    run_smart_group_update.apply_async(args=[sg.pk], kwargs={"notify_after": True}, priority=4)

    messages.info(request, f"Added Priority job for '{sg.group.name}'")
    return redirect("securegroups:audit_list")


@permission_required("securegroups.access_sec_group")
def group_request_add(request, group_id):
    logger.debug(
        "group_request_add called by user %s for group id %s" % (
            request.user, group_id)
    )
    group = Group.objects.get(id=group_id)
    if group in request.user.groups.all():
        # User is already a member of this group.
        logger.warning(
            "User %s attempted to join group id %s but they are already a member."
            % (request.user, group_id)
        )
        messages.warning(request, _("You are already a member of that group."))
        return redirect("securegroups:groups")
    if group.authgroup.open:
        logger.info("%s joining %s as is an open group" %
                    (request.user, group))
        request.user.groups.add(group)
        _log_request(group, request.user, request.user,
                     RequestLog.Type.JOIN, RequestLog.Action.ACCEPT)
        return redirect("securegroups:groups")
    req = GroupRequest.objects.filter(user=request.user, group=group).count()
    if req > 0:
        logger.info(
            "%s attempted to join %s but already has an open application"
            % (request.user, group)
        )
        messages.warning(
            request, _("You already have a pending application for that group.")
        )
        return redirect("securegroups:groups")
    grouprequest = GroupRequest()
    grouprequest.status = _("Pending")
    grouprequest.group = group
    grouprequest.user = request.user
    grouprequest.leave_request = False
    grouprequest.save()
    grouprequest.notify_leaders()
    logger.info(
        "Created group request for user %s to group %s"
        % (request.user, Group.objects.get(id=group_id))
    )
    messages.success(request, _("Applied to group %(group)s.") %
                     {"group": group})
    return redirect("securegroups:groups")


@permission_required("securegroups.access_sec_group")
def group_request_leave(request, group_id):
    logger.debug(
        "group_request_leave called by user %s for group id %s"
        % (request.user, group_id)
    )
    group = Group.objects.get(id=group_id)
    if not GroupManager.check_internal_group(group):
        logger.warning(
            "User %s attempted to leave group id %s but it is not a joinable group"
            % (request.user, group_id)
        )
        messages.warning(request, _("You cannot leave that group"))
        return redirect("securegroups:groups")
    if group not in request.user.groups.all():
        logger.debug(
            "User %s attempted to leave group id %s but they are not a member"
            % (request.user, group_id)
        )
        messages.warning(request, _("You are not a member of that group"))
        return redirect("securegroups:groups")
    if group.authgroup.open:
        logger.info("%s leaving %s as is an open group" %
                    (request.user, group))
        request.user.groups.remove(group)
        _log_request(group, request.user, request.user,
                     RequestLog.Type.LEAVE, RequestLog.Action.ACCEPT)
        return redirect("securegroups:groups")
    req = GroupRequest.objects.filter(user=request.user, group=group).count()
    if req > 0:
        logger.info(
            "%s attempted to leave %s but already has an pending leave request."
            % (request.user, group)
        )
        messages.warning(
            request, _(
                "You already have a pending leave request for that group.")
        )
        return redirect("securegroups:groups")
    if getattr(settings, "GROUPMANAGEMENT_AUTO_LEAVE", False) or getattr(settings, "AUTO_LEAVE", False):
        logger.info(
            "%s leaving joinable group %s due to auto_leave" % (
                request.user, group)
        )
        _log_request(group, request.user, request.user,
                     RequestLog.Type.LEAVE, RequestLog.Action.ACCEPT)
        request.user.groups.remove(group)
        return redirect("securegroups:groups")
    grouprequest = GroupRequest()
    grouprequest.status = _("Pending")
    grouprequest.group = group
    grouprequest.user = request.user
    grouprequest.leave_request = True
    grouprequest.save()
    grouprequest.notify_leaders()
    logger.info(
        "Created group leave request for user %s to group %s"
        % (request.user, Group.objects.get(id=group_id))
    )
    messages.success(request, _(
        "Applied to leave group %(group)s.") % {"group": group})
    return redirect("securegroups:groups")


@permission_required("securegroups.audit_sec_group")
@user_passes_test(GroupManager.can_manage_groups)
def group_membership_remove(request, group_id, user_id):
    logger.debug("group_membership_remove called by user %s for group id %s on user id %s" % (
        request.user, group_id, user_id))
    group = get_object_or_404(Group, id=group_id)
    try:
        # Check its a joinable group i.e. not corp or internal
        # And the user has permission to manage it
        if not GroupManager.check_internal_group(group) or not GroupManager.can_manage_group(request.user, group):
            logger.warning("User %s attempted to remove a user from group %s but permission was denied" % (
                request.user, group_id))
            raise PermissionDenied

        try:
            user = group.user_set.get(id=user_id)
            _log_request(group, user, request.user,
                         RequestLog.Type.REMOVE, RequestLog.Action.REMOVE)
            # Remove group from user
            user.groups.remove(group)
            logger.info("User %s removed user %s from group %s" %
                        (request.user, user, group))
            return JsonResponse({"user_id": user.pk})
        except ObjectDoesNotExist:
            return Http404(_("Does not Exist"))

    except ObjectDoesNotExist:
        return Http404(_("Does not Exist"))
