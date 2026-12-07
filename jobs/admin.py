from django.contrib import admin

from .models import Registration
from .views import AdminAuthenticationForm


@admin.register(Registration)
class RegistrationAdmin(admin.ModelAdmin):
    list_display = ("name", "email", "user", "created_at")
    search_fields = ("name", "email", "user__username")
    readonly_fields = ("user", "name", "email", "password", "created_at")
    fields = readonly_fields


admin.site.login_form = AdminAuthenticationForm
admin.site.login_template = "jobs/login.html"
admin.site.site_header = "Jobsvai administration"
admin.site.site_title = "Jobsvai"
