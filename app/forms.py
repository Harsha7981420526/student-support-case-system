"""Case-related forms shared across roles. Choices come from server-side
allow-lists so tampered values are rejected (SR9)."""
from flask_wtf import FlaskForm
from wtforms import SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length

from .models import CATEGORIES, STATUSES


class CaseForm(FlaskForm):
    category = SelectField("Support category", choices=list(CATEGORIES),
                           validators=[DataRequired()])
    title = StringField("Short summary", validators=[DataRequired(), Length(min=5, max=120)])
    description = TextAreaField("Describe what you need help with",
                                validators=[DataRequired(), Length(min=20, max=5000)])
    submit = SubmitField("Submit request")


class EditCaseForm(FlaskForm):
    title = StringField("Short summary", validators=[DataRequired(), Length(min=5, max=120)])
    description = TextAreaField("Description", validators=[DataRequired(), Length(min=20, max=5000)])
    submit = SubmitField("Save changes")


class MessageForm(FlaskForm):
    body = TextAreaField("Message", validators=[DataRequired(), Length(min=1, max=3000)])
    submit = SubmitField("Send message")


class NoteForm(FlaskForm):
    body = TextAreaField("Internal note (staff only)", validators=[DataRequired(), Length(min=1, max=3000)])
    submit = SubmitField("Add note")


class StatusForm(FlaskForm):
    status = SelectField("Change status", choices=list(STATUSES), validators=[DataRequired()])
    submit = SubmitField("Update status")
