"""Admin forms. Role choices are an allow-list; admins create staff/admin
accounts here because self-registration can only create students (T-S4)."""
from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, SelectField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, Length, Regexp

from ..auth.forms import StrongPassword


class AssignForm(FlaskForm):
    staff_id = SelectField("Assign to adviser", coerce=int, validators=[DataRequired()])
    submit = SubmitField("Assign")


class CreateUserForm(FlaskForm):
    name = StringField("Full name", validators=[
        DataRequired(), Length(min=2, max=100),
        Regexp(r"^[A-Za-zÀ-ſ' .-]+$", message="Name contains invalid characters.")])
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=254)])
    role = SelectField("Role", choices=["staff", "admin"], validators=[DataRequired()])
    password = PasswordField("Temporary password", validators=[DataRequired(), StrongPassword()])
    submit = SubmitField("Create account")


class EditUserForm(FlaskForm):
    role = SelectField("Role", choices=["student", "staff", "admin"], validators=[DataRequired()])
    active = BooleanField("Account active")
    submit = SubmitField("Save changes")
