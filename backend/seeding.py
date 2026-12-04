"""Explicit, idempotent initial-administrator bootstrap from environment secrets."""
import os
from argon2 import PasswordHasher
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from .database import User, Audit

def seed_initial_admin(db):
    password = os.getenv('INITIAL_ADMIN_PASSWORD')
    if not password:
        return None
    email = os.getenv('INITIAL_ADMIN_EMAIL', '').strip().lower()
    existing = db.scalar(select(User).where(User.email == email))
    if existing:
        # Never reset a changed password, unblock, or elevate an existing account.
        return existing
    if not 12 <= len(password) <= 128:
        raise RuntimeError('INITIAL_ADMIN_PASSWORD requires 12–128 characters')
    if len(email) > 254 or '@' not in email or any(c.isspace() for c in email):
        raise RuntimeError('INITIAL_ADMIN_EMAIL must be a valid email address')
    try:
        with db.begin_nested():
            user = User(email=email, password=PasswordHasher().hash(password), role='SUPER_ADMIN',
                        verified=True, blocked=False, must_change_password=True)
            db.add(user)
            db.flush()
            db.add(Audit(actor='system', action='seed initial administrator', detail=email))
        return user
    except IntegrityError:
        # A concurrent initializer won the unique-email insert.
        existing = db.scalar(select(User).where(User.email == email))
        if existing is None:
            raise
        return existing
