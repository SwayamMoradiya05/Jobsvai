import hmac
import secrets
import smtplib
import time

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.views import LoginView
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.utils.crypto import salted_hmac
from django.utils.http import url_has_allowed_host_and_scheme

from .models import Registration

OTP_SESSION_KEY = "password_reset_otp_hash"
OTP_EXPIRY_SESSION_KEY = "password_reset_otp_expiry"
OTP_ATTEMPTS_SESSION_KEY = "password_reset_otp_attempts"
OTP_VERIFIED_SESSION_KEY = "password_reset_otp_verified"
RESET_EMAIL_SESSION_KEY = "password_reset_email"
OTP_LIFETIME_SECONDS = 300
OTP_MAX_ATTEMPTS = 5


def _hash_otp(otp):
    return salted_hmac("jobs.password_reset_otp", otp).hexdigest()


class AdminAuthenticationForm(AuthenticationForm):
    def __init__(self, request=None, *args, **kwargs):
        super().__init__(request, *args, **kwargs)
        self.fields["username"].label = "Email address"
        self.fields["username"].widget = forms.EmailInput(
            attrs={
                "class": "form-control",
                "autocomplete": "username",
                "placeholder": "you@company.com",
            }
        )
        self.fields["password"].widget.attrs.update(
            {
                "class": "form-control",
                "autocomplete": "current-password",
                "placeholder": "Your password",
            }
        )

    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        if not user.is_staff:
            raise ValidationError("This account does not have administrator access.")


class AdminLoginView(LoginView):
    template_name = "jobs/login.html"
    authentication_form = AdminAuthenticationForm
    redirect_authenticated_user = True
    next_page = reverse_lazy("jobs:dashboard")

    def get_success_url(self):
        redirect_to = self.get_redirect_url()
        if redirect_to and url_has_allowed_host_and_scheme(
            redirect_to, allowed_hosts={self.request.get_host()}
        ):
            return redirect_to
        return str(self.next_page)


@login_required
def dashboard(request):
    try:
        display_name = request.user.registration.name
    except Registration.DoesNotExist:
        display_name = request.user.get_full_name().strip() or request.user.email or request.user.get_username()
    return render(request, "jobs/dashboard.html", {"display_name": display_name})


def logout_view(request):
    if request.method != "POST":
        return redirect("jobs:dashboard")
    logout(request)
    messages.success(request, "You have been securely signed out.")
    return redirect("jobs:login")


def _clear_otp_session(request):
    for key in (
        OTP_SESSION_KEY,
        OTP_EXPIRY_SESSION_KEY,
        OTP_ATTEMPTS_SESSION_KEY,
        OTP_VERIFIED_SESSION_KEY,
        RESET_EMAIL_SESSION_KEY,
    ):
        request.session.pop(key, None)


def _registration_for_email(email):
    User = get_user_model()
    matches = User._default_manager.filter(email__iexact=email, is_active=True)
    if matches.count() != 1:
        return None
    user = matches.first()
    return Registration.objects.update_or_create(
        user=user,
        defaults={
            "name": user.get_full_name().strip() or user.get_username(),
            "email": user.email,
            "password": user.password,
        },
    )[0]


def forgot_password(request):
    if request.method == "POST":
        email = request.POST.get("email", "").strip()
        _clear_otp_session(request)
        registration = _registration_for_email(email)

        if registration:
            otp = f"{secrets.randbelow(1_000_000):06d}"
            otp_hash = _hash_otp(otp)
            request.session[OTP_SESSION_KEY] = otp_hash
            request.session[OTP_EXPIRY_SESSION_KEY] = int(time.time()) + OTP_LIFETIME_SECONDS
            request.session[OTP_ATTEMPTS_SESSION_KEY] = 0
            request.session[RESET_EMAIL_SESSION_KEY] = registration.email
            try:
                sent_count = send_mail(
                    subject="Your Jobsvai password reset code",
                    message=(
                        f"Hello {registration.name},\n\n"
                        f"Your password reset code is {otp}. It expires in 5 minutes.\n"
                        "If you did not request this, you can safely ignore this email."
                    ),
                    from_email=settings.DEFAULT_FROM_EMAIL,
                    recipient_list=[registration.email],
                    fail_silently=False,
                )
                if sent_count != 1:
                    raise smtplib.SMTPException("The email backend did not send the reset code.")
            except (OSError, smtplib.SMTPException):
                _clear_otp_session(request)
                messages.error(
                    request,
                    "We could not send a reset email right now. Please try again later.",
                )
                return render(request, "jobs/forgot_password.html")

        messages.success(
            request,
            "If an active account matches that email, a verification code has been sent.",
        )
        return redirect("jobs:verify_otp")
    return render(request, "jobs/forgot_password.html")


def verify_otp(request):
    if request.method == "POST":
        expected = request.session.get(OTP_SESSION_KEY)
        expiry = request.session.get(OTP_EXPIRY_SESSION_KEY, 0)
        attempts = request.session.get(OTP_ATTEMPTS_SESSION_KEY, 0)
        submitted = request.POST.get("otp", "").strip()

        if not expected or int(time.time()) >= expiry or attempts >= OTP_MAX_ATTEMPTS:
            _clear_otp_session(request)
            messages.error(request, "That code has expired. Request a new one to continue.")
            return redirect("jobs:forgot_password")

        submitted_hash = _hash_otp(submitted)
        if not hmac.compare_digest(expected, submitted_hash):
            request.session[OTP_ATTEMPTS_SESSION_KEY] = attempts + 1
            messages.error(request, "That verification code is not valid.")
            return render(request, "jobs/verify_otp.html")

        request.session.pop(OTP_SESSION_KEY, None)
        request.session[OTP_VERIFIED_SESSION_KEY] = True
        return redirect("jobs:reset_password")

    if not request.session.get(OTP_SESSION_KEY):
        messages.info(request, "Start with your email address to request a reset code.")
        return redirect("jobs:forgot_password")
    return render(request, "jobs/verify_otp.html")


def reset_password(request):
    if not request.session.get(OTP_VERIFIED_SESSION_KEY):
        messages.info(request, "Verify your email code before choosing a new password.")
        return redirect("jobs:forgot_password")
    if int(time.time()) >= request.session.get(OTP_EXPIRY_SESSION_KEY, 0):
        _clear_otp_session(request)
        messages.error(request, "Your reset session has expired. Request a new code to continue.")
        return redirect("jobs:forgot_password")

    if request.method == "POST":
        password = request.POST.get("password", "")
        confirmation = request.POST.get("password_confirm", "")
        if password != confirmation:
            messages.error(request, "The passwords do not match.")
            return render(request, "jobs/reset_password.html")

        email = request.session.get(RESET_EMAIL_SESSION_KEY)
        if not email:
            messages.error(request, "Your reset session has expired. Please start again.")
            _clear_otp_session(request)
            return redirect("jobs:forgot_password")

        try:
            registration = Registration.objects.select_related("user").get(
                email=email, user__is_active=True
            )
        except Registration.DoesNotExist:
            _clear_otp_session(request)
            messages.error(request, "Your reset session has expired. Please start again.")
            return redirect("jobs:forgot_password")

        try:
            validate_password(password, user=registration.user)
        except ValidationError as exc:
            for error in exc.messages:
                messages.error(request, error)
            return render(request, "jobs/reset_password.html")

        registration.user.set_password(password)
        registration.user.save(update_fields=["password"])
        _clear_otp_session(request)
        messages.success(request, "Your password has been updated. Sign in with your new password.")
        return redirect("jobs:login")

    return render(request, "jobs/reset_password.html")
