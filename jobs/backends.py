from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend


class EmailAuthenticationBackend(ModelBackend):
    def authenticate(self, request, username=None, password=None, **kwargs):
        if username is None:
            username = kwargs.get(get_user_model().USERNAME_FIELD)
        if not username or password is None:
            return None

        UserModel = get_user_model()
        matches = UserModel._default_manager.filter(email__iexact=username)
        if matches.count() != 1:
            return None
        user = matches.first()
        if user and user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None
