from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth.models import Group, User
from django.db import IntegrityError
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from allianceauth.eveonline.models import EveCorporationInfo
from allianceauth.tests.auth_utils import AuthUtils

from ..models import AltCorpFilter, GracePeriodRecord, MemberAuditResult, SmartFilter, SmartGroup, UserInGroupFilter
from ..tasks import publish_member_audit, run_smart_group_update


class SavedAuditTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        corp = EveCorporationInfo.objects.create(
            corporation_id=10, corporation_name="Test Corp", corporation_ticker="TC", member_count=1,
        )
        cls.filter = AltCorpFilter.objects.create(
            name="Corp filter", description="Must be in Test Corp", alt_corp=corp,
        )
        cls.binding = SmartFilter.objects.get(
            object_id=cls.filter.pk, content_type__model="altcorpfilter",
        )
        cls.group = Group.objects.create(name="Audited group")
        cls.smart_group = SmartGroup.objects.create(group=cls.group, notify_on_remove=False)
        cls.smart_group.filters.add(cls.binding)

        cls.leader = AuthUtils.create_user("audit-leader")
        AuthUtils.add_main_character_2(
            cls.leader, "Audit Leader", 9002, corp_id=11, corp_name="Leader Corp", corp_ticker="LC",
        )
        cls.leader.user_permissions.add(AuthUtils.get_permission_by_name("securegroups.audit_sec_group"))
        cls.group.authgroup.group_leaders.add(cls.leader)

        cls.member = AuthUtils.create_user("audit-member")
        AuthUtils.add_main_character_2(
            cls.member, "Test Main", 9001, corp_id=10, corp_name="Test Corp", corp_ticker="TC",
        )
        User.groups.through.objects.create(user=cls.member, group=cls.group)

    def setUp(self):
        self.client.force_login(self.leader)
        self.url = reverse("securegroups:audit", args=[self.smart_group.pk])
        self.filter_url = reverse("securegroups:audit_check", args=[self.smart_group.pk, self.binding.pk])

    def result(self, check, message):
        return MemberAuditResult(
            group=self.smart_group, user=self.member,
            checks={str(self.binding.pk): {"check": check, "message": message}},
        )

    def test_worker_publishes_the_checks_it_already_ran(self):
        extra_member = AuthUtils.create_user("skipped-member")
        User.groups.through.objects.create(user=extra_member, group=self.group)

        with patch.object(AltCorpFilter, "audit_filter", return_value={
            self.member.pk: {"check": True, "message": "Checked by worker"},
        }) as audit:
            run_smart_group_update(self.smart_group.pk)
            audit.assert_called_once()

        self.smart_group.refresh_from_db()
        self.assertIsNotNone(self.smart_group.audit_updated_at)
        self.assertEqual(MemberAuditResult.objects.get(group=self.smart_group).checks, {
            str(self.binding.pk): {"check": True, "message": "Checked by worker"},
        })
        self.assertFalse(self.group.user_set.filter(pk=extra_member.pk).exists())

        with patch.object(AltCorpFilter, "audit_filter", side_effect=AssertionError) as audit:
            response = self.client.get(self.url)
            self.assertContains(response, "Results updated")
            self.assertContains(response, "Checked by worker")
            self.assertContains(response, "Pass")
            response = self.client.post(self.filter_url)
            self.assertEqual(response.json(), [{
                "uid": self.member.pk, "fid": str(self.binding.pk),
                "result": True, "message": "Checked by worker",
            }])
            audit.assert_not_called()

    def test_open_before_first_run_shows_unknown(self):
        with patch.object(AltCorpFilter, "audit_filter", side_effect=AssertionError) as audit:
            response = self.client.get(self.url)
            audit.assert_not_called()

        self.assertEqual(response.status_code, 200, response.headers.get("Location"))
        self.assertContains(response, "Results will appear after the next Secure Group update.")
        self.assertContains(response, "Not checked")

    def test_roster_is_paginated_and_search_reads_all_pages(self):
        User.objects.bulk_create([User(username=f"pilot-{i:04d}") for i in range(999)])
        user_ids = list(User.objects.filter(username__startswith="pilot-").values_list("pk", flat=True))
        User.groups.through.objects.bulk_create([
            User.groups.through(user_id=user_id, group_id=self.group.pk) for user_id in user_ids
        ])
        publish_member_audit(self.smart_group, timezone.now(), [self.result(True, "Checked")] + [
            MemberAuditResult(
                group=self.smart_group, user_id=user_id,
                checks={str(self.binding.pk): {"check": True, "message": "Checked"}},
            ) for user_id in user_ids
        ])

        response = self.client.get(self.url)
        self.assertContains(response, "Page 1 of 20")
        self.assertEqual(len(response.context["rows"]), 50)
        self.assertEqual(response.context["page_obj"].paginator.count, 1000)
        self.assertContains(response, 'title="Checked"', count=50)
        first = {member.pk for member, _ in response.context["rows"]}

        response = self.client.get(self.url, {"page": 2})
        self.assertContains(response, "Page 2 of 20")
        self.assertEqual(len(response.context["rows"]), 50)
        self.assertFalse(first & {member.pk for member, _ in response.context["rows"]})

        response = self.client.get(self.url, {"q": "pilot-0998"})
        self.assertContains(response, "pilot-0998")
        self.assertEqual(response.context["page_obj"].paginator.count, 1)

    def test_pending_removal_filter_uses_current_grace_records(self):
        GracePeriodRecord.objects.create(
            group=self.smart_group, user=self.member, grace_filter=self.binding,
            expires=timezone.now() + timedelta(days=1),
        )
        self.assertContains(self.client.get(self.url, {"pending": "yes"}), "Test Main")
        self.assertNotContains(self.client.get(self.url, {"pending": "no"}), "Test Main")

    def test_smart_filter_sort_orders_all_pages_and_keeps_unknown_results_last(self):
        User.objects.bulk_create([User(username=f"pilot-{number:02d}") for number in range(52)])
        user_ids = list(User.objects.filter(username__startswith="pilot-").order_by("username").values_list("pk", flat=True))
        User.groups.through.objects.bulk_create([
            User.groups.through(user_id=user_id, group_id=self.group.pk) for user_id in user_ids
        ])
        other_filter = UserInGroupFilter.objects.create(name="Group check", description="Required group")
        other_binding = SmartFilter.objects.get(content_type__model="useringroupfilter", object_id=other_filter.pk)
        self.smart_group.filters.add(other_binding)
        failed = self.result(False, "Must be reviewed")
        failed.checks[str(other_binding.pk)] = {"check": True, "message": "Member of required group"}
        publish_member_audit(self.smart_group, timezone.now(), [failed] + [
            MemberAuditResult(group=self.smart_group, user_id=user_id, checks={
                str(self.binding.pk): {"check": True if index < 50 else None, "message": ""},
                str(other_binding.pk): {"check": False, "message": ""},
            }) for index, user_id in enumerate(user_ids[:-1])
        ])

        with patch.object(AltCorpFilter, "audit_filter", side_effect=AssertionError) as audit:
            failures = self.client.get(self.url, {"sort": self.binding.pk})
            passes = self.client.get(self.url, {"sort": self.binding.pk, "direction": "pass"})
            last_page = self.client.get(self.url, {"sort": self.binding.pk, "page": 2})
            other = self.client.get(self.url, {"sort": other_binding.pk})
            audit.assert_not_called()

        self.assertEqual(failures.context["rows"][0][0], self.member)
        self.assertContains(failures, 'aria-sort="ascending"')
        self.assertContains(failures, f"sort={self.binding.pk}&amp;direction=pass")
        self.assertNotIn(self.member, [member for member, _ in passes.context["rows"]])
        self.assertContains(passes, 'aria-sort="descending"')
        self.assertEqual([member.pk for member, _ in last_page.context["rows"]], user_ids[-3:])
        self.assertNotIn(self.member, [member for member, _ in other.context["rows"]])

    def test_sort_preserves_search_and_pending_filter_and_rejects_an_unattached_filter(self):
        response = self.client.get(self.url, {
            "q": "Test", "pending": "no", "page": 2, "sort": self.binding.pk, "direction": "pass",
        })
        self.assertContains(response, f'href="?q=Test&amp;pending=no&amp;sort={self.binding.pk}&amp;direction=fail"')
        self.assertContains(response, f'href="{self.url}?q=Test&amp;pending=no"')

        response = self.client.get(self.url, {"sort": self.binding.pk + 100})
        self.assertFalse(response.context["active_sort"]["explicit"])
        self.assertContains(response, 'data-sort-key="user" aria-sort="ascending"')

    def test_filters_saved_results_across_pages_and_combines_multiple_checks(self):
        other_filter = UserInGroupFilter.objects.create(name="Group check", description="Required group")
        other_binding = SmartFilter.objects.get(content_type__model="useringroupfilter", object_id=other_filter.pk)
        self.smart_group.filters.add(other_binding)
        first_key, second_key = str(self.binding.pk), str(other_binding.pk)
        first_param, second_param = f"result_{first_key}", f"result_{second_key}"

        User.objects.bulk_create([User(username=f"pilot-{number:02d}") for number in range(51)])
        passers = list(User.objects.filter(username__startswith="pilot-").order_by("username"))
        unknown = [AuthUtils.create_user(name) for name in ("null-result", "missing-check", "no-snapshot")]
        User.groups.through.objects.bulk_create([
            User.groups.through(user=member, group=self.group) for member in [*passers, *unknown]
        ])
        failed = self.result(False, "Failed")
        failed.checks[second_key] = {"check": True, "message": ""}
        publish_member_audit(self.smart_group, timezone.now(), [
            failed,
            MemberAuditResult(group=self.smart_group, user=unknown[0], checks={first_key: {"check": None}}),
            MemberAuditResult(group=self.smart_group, user=unknown[1], checks={second_key: {"check": True}}),
            *[MemberAuditResult(group=self.smart_group, user=member, checks={
                first_key: {"check": True}, second_key: {"check": member == passers[-1]},
            }) for member in passers],
        ])

        with patch.object(AltCorpFilter, "audit_filter", side_effect=AssertionError) as audit:
            response = self.client.get(self.url, {first_param: "pass", "q": "pilot"})
            self.assertEqual(response.context["page_obj"].paginator.count, 51)
            self.assertContains(response, f'{first_param}=pass&amp;q=pilot&amp;page=2')
            self.assertContains(response, '<option value="pass" selected>Pass</option>')

            cases = (
                ({first_param: "fail"}, {self.member}),
                ({first_param: "unchecked"}, set(unknown)),
                ({first_param: "pass", second_param: "pass", "sort": second_key}, {passers[-1]}),
                ({first_param: "fail", second_param: "fail"}, set()),
            )
            for params, expected in cases:
                with self.subTest(params=params):
                    response = self.client.get(self.url, params)
                    self.assertEqual({member for member, _ in response.context["rows"]}, expected)
            audit.assert_not_called()

        self.assertContains(response, "No members match these filters.")
        self.assertContains(response, f'name="{first_param}"')
        self.assertContains(response, f'name="{second_param}"')

        response = self.client.get(self.url, {first_param: "invalid", "result_999999": "fail"})
        self.assertEqual(response.context["page_obj"].paginator.count, 55)

    def test_audit_tooltip_displays_break_tags_as_line_breaks_and_escapes_other_text(self):
        message = 'Pilot "One"<br>Pilot & Two<BR />Pilot Three<br/>Pilot <Four>'
        publish_member_audit(self.smart_group, timezone.now(), [self.result(True, message)])

        response = self.client.get(self.url)
        self.assertContains(response, 'title="Pilot &quot;One&quot;\nPilot &amp; Two\nPilot Three\nPilot &lt;Four&gt;"')
        self.assertEqual(self.client.post(self.filter_url).json()[0]["message"], message)

    def test_clear_filters_keeps_sort_when_the_list_is_empty(self):
        response = self.client.get(self.url, {
            "q": "missing pilot", "pending": "yes", f"result_{self.binding.pk}": "pass",
            "sort": "organization", "direction": "desc",
        })
        self.assertContains(response, "No members match these filters.")
        self.assertContains(response, f'href="{self.url}?sort=organization&amp;direction=desc">Clear filters</a>')

        response = self.client.get(self.url, {"sort": "organization", "direction": "desc"})
        self.assertContains(response, "Test Main")
        self.assertNotContains(response, "Clear filters")

    def test_user_and_organization_sort_use_the_displayed_names(self):
        alpha = AuthUtils.create_user("zz-account")
        zulu = AuthUtils.create_user("aaa-account")
        beta = AuthUtils.create_user("mm-account")
        no_main = AuthUtils.create_user("apple-account")
        AuthUtils.add_main_character_2(
            alpha, "alpha Pilot", 9101, corp_id=10, corp_name="Test Corp",
            alliance_id=1, alliance_name="Zulu Alliance",
        )
        AuthUtils.add_main_character_2(
            zulu, "Zulu Pilot", 9102, corp_id=10, corp_name="Test Corp",
            alliance_id=2, alliance_name="Alpha Alliance",
        )
        AuthUtils.add_main_character_2(beta, "Beta Pilot", 9103, corp_id=12, corp_name="Harbor Corp")
        User.groups.through.objects.bulk_create([
            User.groups.through(user=member, group=self.group) for member in (alpha, zulu, beta, no_main)
        ])

        cases = (
            ({}, [alpha, no_main, beta, self.member, zulu]),
            ({"sort": "user", "direction": "desc"}, [zulu, self.member, beta, no_main, alpha]),
            ({"sort": "organization"}, [beta, zulu, alpha, self.member, no_main]),
            ({"sort": "organization", "direction": "desc"}, [alpha, zulu, self.member, beta, no_main]),
        )
        for params, expected in cases:
            with self.subTest(params=params):
                response = self.client.get(self.url, params)
                self.assertEqual([member for member, _ in response.context["rows"]], expected)

    def test_pending_removal_sort_prioritizes_grace_records_across_pages(self):
        names = [User(username=f"audit-pilot-{number:02d}") for number in range(50)]
        User.objects.bulk_create(names)
        user_ids = User.objects.filter(username__startswith="audit-pilot-").values_list("pk", flat=True)
        User.groups.through.objects.bulk_create([
            User.groups.through(user_id=user_id, group_id=self.group.pk) for user_id in user_ids
        ])
        GracePeriodRecord.objects.create(
            group=self.smart_group, user=self.member, grace_filter=self.binding,
            expires=timezone.now() + timedelta(days=1),
        )

        response = self.client.get(self.url, {"q": "audit", "sort": "pending"})
        self.assertEqual(response.context["rows"][0][0], self.member)
        self.assertContains(response, 'data-sort-key="pending" aria-sort="descending"')
        self.assertContains(response, '?q=audit&amp;sort=pending&amp;direction=no')
        self.assertContains(response, '?q=audit&amp;sort=pending&amp;page=2')

        response = self.client.get(self.url, {"q": "audit", "sort": "pending", "direction": "no", "page": 2})
        self.assertEqual([member for member, _ in response.context["rows"]], [self.member])
        self.assertContains(response, 'data-sort-key="pending" aria-sort="ascending"')

        response = self.client.get(self.url, {"pending": "yes", "sort": "pending", "direction": "no"})
        self.assertEqual([member for member, _ in response.context["rows"]], [self.member])

    def test_newer_results_survive_an_older_or_failed_run(self):
        started_at = timezone.now()
        publish_member_audit(self.smart_group, started_at, [self.result(True, "Latest")])
        publish_member_audit(self.smart_group, started_at - timedelta(seconds=1), [self.result(False, "Old")])

        with patch.object(MemberAuditResult.objects, "bulk_create", side_effect=IntegrityError):
            with self.assertRaises(IntegrityError):
                publish_member_audit(self.smart_group, started_at + timedelta(seconds=1), [])

        self.smart_group.refresh_from_db()
        self.assertEqual(self.smart_group.audit_started_at, started_at)
        self.assertEqual(MemberAuditResult.objects.get(group=self.smart_group).checks, {
            str(self.binding.pk): {"check": True, "message": "Latest"},
        })

    def test_automatic_group_saves_results_for_new_members(self):
        self.smart_group.auto_group = True
        self.smart_group.save(update_fields=["auto_group"])
        User.groups.through.objects.filter(user=self.member, group=self.group).delete()
        with patch.object(AltCorpFilter, "audit_filter", return_value={
            self.member.pk: {"check": True, "message": "Eligible"},
        }):
            run_smart_group_update(self.smart_group.pk)

        self.assertTrue(self.group.user_set.filter(pk=self.member.pk).exists())
        self.assertTrue(MemberAuditResult.objects.filter(group=self.smart_group, user=self.member).exists())

    def test_audit_and_legacy_endpoint_respect_group_visibility(self):
        other = SmartGroup.objects.create(group=Group.objects.create(name="Other group"))
        other.filters.add(self.binding)
        self.assertEqual(self.client.get(reverse("securegroups:audit", args=[other.pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse("securegroups:audit_check", args=[
            other.pk, self.binding.pk,
        ])).status_code, 404)
