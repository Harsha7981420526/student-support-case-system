"""Authentication forms. All validation runs server-side (SR9)."""
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp, ValidationError

from ..security import MAX_PASSWORD_LENGTH, password_policy_errors


class StrongPassword:
    """WTForms validator applying the password policy (SR3)."""

    def __call__(self, form, field):
        errors = password_policy_errors(field.data or "")
        if errors:
            raise ValidationError("Password " + ", ".join(errors) + ".")


class LoginForm(FlaskForm):
    email = StringField("University email", validators=[DataRequired(), Email(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=MAX_PASSWORD_LENGTH)])
    submit = SubmitField("Log in")


class RegistrationForm(FlaskForm):
    # Note: there is deliberately no "role" field - self-registration always
    # creates a student account (T-S4).
    student_id = StringField("Student ID", validators=[
        DataRequired(), Regexp(r"^[A-Za-z0-9]{6,12}$", message="Student ID must be 6-12 letters or digits.")])
    name = StringField("Full name", validators=[
        DataRequired(), Length(min=2, max=100),
        Regexp(r"^[A-Za-zÀ-ſ' .-]+$", message="Name contains invalid characters.")])
    email = StringField("University email", validators=[DataRequired(), Email(), Length(max=254)])
    course = StringField("Course / programme", validators=[DataRequired(), Length(min=2, max=120)])
    password = PasswordField("Password", validators=[DataRequired(), StrongPassword()])
    confirm = PasswordField("Confirm password", validators=[
        DataRequired(), EqualTo("password", message="Passwords do not match.")])
    submit = SubmitField("Create account")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), Length(max=MAX_PASSWORD_LENGTH)])
    new_password = PasswordField("New password", validators=[DataRequired(), StrongPassword()])
    confirm = PasswordField("Confirm new password", validators=[
        DataRequired(), EqualTo("new_password", message="Passwords do not match.")])
    submit = SubmitField("Change password")
