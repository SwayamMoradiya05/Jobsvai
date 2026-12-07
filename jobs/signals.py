from django.contrib.auth import get_user_model
from django.db.models.signals import post_save
from django.dispatch import receiver

from .models import Registration


@receiver(post_save, sender=get_user_model())
def sync_registration_profile(sender, instance, **kwargs):
    email = instance.email.strip()
    if not email:
        Registration.objects.filter(user=instance).delete()
        return

    Registration.objects.update_or_create(
        user=instance,
        defaults={
            "name": instance.get_full_name().strip() or instance.get_username(),
            "email": email,
            "password": instance.password,
        },
    )
