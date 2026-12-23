# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
import logging
import re

import rest_email_auth.serializers
from certego_saas.ext.upload import Slack
from certego_saas.models import User
from certego_saas.settings import certego_apps_settings
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from durin.models import AuthToken
from rest_email_auth import models as rest_email_auth_models
from rest_email_auth import signals
from rest_framework import serializers as rfs
from rest_framework.authtoken.serializers import AuthTokenSerializer
from slack_sdk.errors import SlackApiError

from greedybear.regex import REGEX_PASSWORD

from .models import UserProfile

logger = logging.getLogger(__name__)

__all__ = [
    "ChangePasswordSerializer",
    "EmailVerificationSerializer",
    "GreedyBearPasswordResetSerializer",
    "RegistrationSerializer",
    "UserProfileSerializer",
]


class UserProfileSerializer(rfs.ModelSerializer):
    class Meta:
        model = UserProfile
        exclude = ("user",)


class RegistrationSerializer(rest_email_auth.serializers.RegistrationSerializer):
    class Meta:
        model = User
        fields = (
            "username",
            "email",
            "first_name",
            "last_name",
            "password",
            "is_active",
            "profile",
        )
        extra_kwargs = {
            "password": {
                "style": {"input_type": "password"},
                "write_only": True,
            },
            "first_name": {
                "required": True,
                "write_only": True,
            },
            "last_name": {
                "required": True,
                "write_only": True,
            },
        }

    profile = UserProfileSerializer(write_only=True)
    is_active = rfs.BooleanField(default=False, read_only=True)

    def validate_profile(self, profile):
        logger.info(f"{profile}")

        self._profile_serializer = UserProfileSerializer(data=profile)
        self._profile_serializer.is_valid(raise_exception=True)
        return profile

    def validate_password(self, password):
        super().validate_password(password)

        if re.match(REGEX_PASSWORD, password):
            return password
        raise ValidationError("Invalid password")

    def create(self, validated_data):
        validated_data.pop("profile", None)
        validated_data["is_active"] = False
        email = validated_data.pop("email")
        password = validated_data.pop("password")

        user = User(**validated_data)
        user.set_password(password)
        user.email = email

        existing = rest_email_auth_models.EmailAddress.objects.filter(email__iexact=email).first()
        if existing:
            # do not leak registered emails: no new user, only a notification
            existing.send_duplicate_notification()
            return user

        with transaction.atomic():
            user.save()
            email_instance = rest_email_auth_models.EmailAddress.objects.create(email=email, is_primary=True, user=user)
            self._profile_serializer.save(user=user)
            confirmation = rest_email_auth_models.EmailConfirmation.objects.create(email=email_instance)
            # send the verification email only if the whole registration was committed
            transaction.on_commit(confirmation.send)

        user.refresh_from_db()
        signals.user_registered.send(sender=self.__class__, user=user)
        return user


class EmailVerificationSerializer(rest_email_auth.serializers.EmailVerificationSerializer):
    def validate_key(self, key):
        try:
            return super().validate_key(key)
        except rfs.ValidationError as exc:
            # custom error messages
            err_str = str(exc.detail)
            if "invalid" in err_str:
                exc.detail = "The provided verification key is invalid or your email address is already verified."  # ty: ignore[invalid-assignment]
            if "expired" in err_str:
                exc.detail = "The provided verification key has expired or your email address is already verified."  # ty: ignore[invalid-assignment]
            raise

    def save(self):
        """
        Confirm the email address matching the confirmation key.
        Then mark user as active.
        """
        user = self._confirmation.email.user  # ty: ignore[unresolved-attribute]  # set by validate_key()
        with transaction.atomic():
            super().save()

        # Send msg on slack
        if certego_apps_settings.SLACK_TOKEN and certego_apps_settings.DEFAULT_SLACK_CHANNEL:
            try:
                userprofile = user.user_profile
                user_admin_link = f"{settings.HOST_URI}/admin/certego_saas_user/user/{user.pk}"
                userprofile_admin_link = f"{settings.HOST_URI}/admin/authentication/userprofile/{userprofile.pk}"
                slack = Slack()
                slack.send_message(
                    title="Newly registered user!!",
                    body=(
                        f"- User(#{user.pk}, {user.username},"
                        f"{user.email}, <{user_admin_link} |admin link>)\n"
                        f"- UserProfile({userprofile.company_name},"
                        f"{userprofile.company_role}, )"
                        f"<{userprofile_admin_link} |admin link>)"
                    ),
                    channel=certego_apps_settings.DEFAULT_SLACK_CHANNEL,
                )
            except SlackApiError:
                logger.exception(f"Slack message failed for user(#{user.pk})")


class GreedyBearPasswordResetSerializer(rest_email_auth.serializers.PasswordResetSerializer):
    def save(self):
        with transaction.atomic():
            token = rest_email_auth_models.PasswordResetToken.objects.select_related("email__user").get(key=self.validated_data["key"])
            user = token.email.user

            result = super().save()
            AuthToken.objects.filter(user=user).delete()

        return result


class LoginSerializer(AuthTokenSerializer):
    @staticmethod
    def _get_user_by_email(email):
        """
        Find the account an email address belongs to, ignoring case.

        User.email is not unique, so several accounts can match. In that case
        only the account with exactly this address is used.

        Args:
            email: The login value entered by the user.

        Returns:
            The matching user, or None if there is no match or it is ambiguous.
        """
        users = list(User.objects.filter(email__iexact=email))
        if len(users) > 1:
            exact_email = User.objects.normalize_email(email)
            users = [user for user in users if user.email == exact_email]
        return users[0] if len(users) == 1 else None

    def validate(self, attrs):
        login_value = attrs.get("username")
        # If user has entered email we try email->username mapping
        user = self._get_user_by_email(login_value)
        if user is not None:
            attrs["username"] = user.username
        else:
            # Either user has entered username, or email entered doesn't exist
            user = User.objects.filter(username=login_value).first()

        try:
            return super().validate(attrs)
        except rfs.ValidationError as exc:
            if user is None:
                # we do not want to leak info
                # so just raise the original exception without context.
                # Hash a password anyway, so this takes as long as the case below.
                User().set_password(attrs.get("password") or "")
                raise exc from None
            # The status messages are only shown once the right password is given,
            # otherwise anyone could probe which accounts exist and what state they are in.
            # The password is checked for every existing account, active or not,
            # so the time taken does not give the account state away either.
            password_is_right = user.check_password(attrs.get("password") or "")
            if not user.is_active:
                if password_is_right:
                    if user.is_email_verified is False:
                        exc.detail = "Your account is pending email verification."  # ty: ignore[invalid-assignment]
                    elif user.approved is None:
                        exc.detail = "Your account is pending activation by our team."  # ty: ignore[invalid-assignment]
                    elif user.approved is False:
                        exc.detail = "Your account was declined."  # ty: ignore[invalid-assignment]
                logger.info(f"User {user} is not active. Error message: {exc.detail}")
            raise exc from None


class ChangePasswordSerializer(rfs.Serializer):
    old_password = rfs.CharField(required=True)
    new_password = rfs.CharField(required=True)

    def validate_old_password(self, value):
        request = self.context.get("request")
        if request and hasattr(request, "user"):
            user = request.user
            if not user.check_password(value):
                logger.info(f"'{user.username}' has inputted invalid old password.")
                raise rfs.ValidationError("Invalid old password")
        return value

    def validate_new_password(self, value):
        if not re.match(REGEX_PASSWORD, value):
            request = self.context.get("request")
            if request and hasattr(request, "user"):
                logger.info(f"'{request.user.username}' has inputted invalid new password.")
            raise rfs.ValidationError("Invalid new password.")
        return value
