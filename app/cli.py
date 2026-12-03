"""Command-line tools for setting up the system.

    flask --app run create-admin     # create the first administrator (prompts)
    flask --app run seed-demo        # demo data for local testing only
    flask --app run verify-audit     # check audit log integrity
"""
import click
from flask import current_app

from .audit import log_event, verify_chain
from .extensions import db
from .models import CaseMessage, InternalNote, User
from .security import hash_password, password_policy_errors
from .services import create_case

DEMO_PASSWORD = "DemoPass2026!"  # documented in README; demo data refuses to load in production


def init_cli(app):
    @app.cli.command("create-admin")
    @click.option("--name", prompt=True)
    @click.option("--email", prompt=True)
    @click.password_option()
    def create_admin(name, email, password):
        """Create an administrator account."""
        errors = password_policy_errors(password)
        if errors:
            raise click.ClickException("Password " + ", ".join(errors))
        email = email.strip().lower()
        if User.query.filter_by(email=email).first():
            raise click.ClickException("A user with that email already exists.")
        user = User(name=name.strip(), email=email, role="admin", password_hash=hash_password(password))
        db.session.add(user)
        db.session.flush()
        log_event("user.created", "user", user.id, "role=admin (cli)")
        db.session.commit()
        click.echo(f"Admin account created for {email}.")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Load demonstration users and cases (development only)."""
        if current_app.config.get("ENV_NAME") == "production":
            raise click.ClickException("Refusing to load demo data in production.")
        if User.query.first():
            raise click.ClickException("Database is not empty; demo data not loaded.")

        def user(name, email, role, student_id=None, course=None):
            u = User(name=name, email=email, role=role, student_id=student_id, course=course,
                     password_hash=hash_password(DEMO_PASSWORD))
            db.session.add(u)
            db.session.flush()
            return u

        admin = user("Alex Morgan", "admin@demo.ac.uk", "admin")
        priya = user("Priya Shah", "priya.staff@demo.ac.uk", "staff")
        tom = user("Tom Okafor", "tom.staff@demo.ac.uk", "staff")
        jane = user("Jane Doe", "jane@demo.ac.uk", "student", "S2300001", "BSc Psychology")
        omar = user("Omar Ali", "omar@demo.ac.uk", "student", "S2300002", "BSc Computer Science")
        db.session.commit()

        c1 = create_case(jane, "Wellbeing", "Feeling overwhelmed before exams",
                         "I have been struggling to sleep and feel very anxious about my upcoming exams.")
        c1.assigned_staff_id, c1.status = priya.id, "In Progress"
        db.session.add(CaseMessage(case_id=c1.id, author_user_id=priya.id,
                                   body="Thank you for reaching out, Jane. Could we arrange a call this week?"))
        db.session.add(InternalNote(case_id=c1.id, author_user_id=priya.id,
                                    body="Offered wellbeing appointment. Consider referral to counselling."))
        c2 = create_case(jane, "Academic", "Extension for coursework",
                         "I would like to request an extension for my research methods report due to illness.")
        c2.assigned_staff_id, c2.status = tom.id, "Awaiting Student"
        db.session.add(CaseMessage(case_id=c2.id, author_user_id=tom.id,
                                   body="Please upload or describe the evidence of illness you have."))
        create_case(omar, "Financial", "Help with hardship fund",
                    "My student loan payment was delayed and I cannot pay my rent this month.")
        create_case(omar, "Accommodation", "Damp in my room",
                    "There is serious damp and mould in my halls bedroom which is affecting my health.")
        log_event("demo.seeded", actor=admin)
        db.session.commit()
        click.echo("Demo data loaded. All demo accounts use the password: " + DEMO_PASSWORD)
        for u in (admin, priya, tom, jane, omar):
            click.echo(f"  {u.role:<8} {u.email}")

    @app.cli.command("verify-audit")
    def verify_audit():
        """Verify the audit log hash chain."""
        ok, broken = verify_chain()
        if ok:
            click.echo("Audit log intact.")
        else:
            raise click.ClickException(f"Audit log integrity FAILED at entry {broken}.")
