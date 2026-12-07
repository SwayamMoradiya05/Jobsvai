import re
import time

from django.core import mail
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from .views import OTP_EXPIRY_SESSION_KEY

User = get_user_model()


class AuthenticationFlowTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(
            username="admin@example.com",
            email="admin@example.com",
            first_name="Elena",
            last_name="Rivera",
            password="OriginalPassword!728",
            is_staff=True,
        )

    def test_staff_login_redirects_to_dashboard_and_logout_clears_session(self):
        response = self.client.post(
            reverse("jobs:login"),
            {"username": self.admin.email, "password": "OriginalPassword!728"},
        )
        self.assertRedirects(response, reverse("jobs:dashboard"))
        self.assertContains(self.client.get(reverse("jobs:dashboard")), "Workspace activity")

        response = self.client.post(reverse("jobs:logout"))
        self.assertRedirects(response, reverse("jobs:login"))
        self.assertRedirects(self.client.get(reverse("jobs:dashboard")), f"{reverse('jobs:login')}?next=/dashboard/")

    def test_non_staff_account_cannot_use_admin_login(self):
        User.objects.create_user(
            username="member@example.com",
            email="member@example.com",
            first_name="Avery",
            last_name="Lane",
            password="AnotherPassword!728",
        )
        response = self.client.post(
            reverse("jobs:login"),
            {"username": "member@example.com", "password": "AnotherPassword!728"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "does not have administrator access")

    def test_django_admin_uses_custom_email_login_page(self):
        response = self.client.get("/admin/login/")
        self.assertContains(response, "Sign in to your")
        response = self.client.post(
            "/admin/login/",
            {"username": self.admin.email, "password": "OriginalPassword!728"},
        )
        self.assertRedirects(response, reverse("jobs:dashboard"))

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_email_otp_verifies_and_resets_password(self):
        response = self.client.post(
            reverse("jobs:forgot_password"), {"email": self.admin.email}
        )
        self.assertRedirects(response, reverse("jobs:verify_otp"))
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [self.admin.email])
        otp = re.search(r"\b(\d{6})\b", mail.outbox[0].body).group(1)

        response = self.client.post(reverse("jobs:verify_otp"), {"otp": "000000"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "not valid")

        response = self.client.post(reverse("jobs:verify_otp"), {"otp": otp})
        self.assertRedirects(response, reverse("jobs:reset_password"))
        response = self.client.post(
            reverse("jobs:reset_password"),
            {
                "password": "NewUniquePassphrase!904",
                "password_confirm": "NewUniquePassphrase!904",
            },
        )
        self.assertRedirects(response, reverse("jobs:login"))
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.check_password("NewUniquePassphrase!904"))
        self.assertFalse(self.client.session.get("password_reset_otp_verified", False))

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_expired_otp_cannot_be_used(self):
        self.client.post(reverse("jobs:forgot_password"), {"email": self.admin.email})
        session = self.client.session
        session[OTP_EXPIRY_SESSION_KEY] = int(time.time()) - 1
        session.save()

        response = self.client.post(reverse("jobs:verify_otp"), {"otp": "123456"})
        self.assertRedirects(response, reverse("jobs:forgot_password"))
        self.assertNotIn(OTP_EXPIRY_SESSION_KEY, self.client.session)

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_reset_authorization_expires_after_code_is_verified(self):
        self.client.post(reverse("jobs:forgot_password"), {"email": self.admin.email})
        otp = re.search(r"\b(\d{6})\b", mail.outbox[0].body).group(1)
        self.client.post(reverse("jobs:verify_otp"), {"otp": otp})
        session = self.client.session
        session[OTP_EXPIRY_SESSION_KEY] = int(time.time()) - 1
        session.save()

        response = self.client.get(reverse("jobs:reset_password"))
        self.assertRedirects(response, reverse("jobs:forgot_password"))
        self.assertFalse(self.client.session.get("password_reset_otp_verified", False))
