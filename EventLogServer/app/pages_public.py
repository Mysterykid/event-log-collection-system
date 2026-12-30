"""Public pages: Welcome, Login, Sign up, Logout."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Form, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import get_db
from .models import LoginAttempt, User, utcnow
from .security import (check_csrf, check_login, client_ip, hash_password, login_session,
                       password_problem, session_user)
from .web import flash, home_for, redirect, render, safe_next

router = APIRouter(include_in_schema=False)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@router.get("/")
def welcome(request: Request, db: Session = Depends(get_db)):
    return render(request, "public/welcome.html", session_user(request, db))


# --------------------------------------------------------------------- login
@router.get("/login")
def login_page(request: Request, next: str = "", db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user:
        return redirect(home_for(user))
    return render(request, "public/login.html", next=safe_next(next), username="")


@router.post("/login", dependencies=[Depends(check_csrf)])
def login(request: Request, username: str = Form(""), password: str = Form(""),
          next: str = Form(""), db: Session = Depends(get_db)):
    ip = client_ip(request)
    user, message, code = check_login(db, ip, username, password)
    if user is None:
        return render(request, "public/login.html", status_code=code, error=message,
                      next=safe_next(next), username=username.strip()[:255])

    user.last_login = utcnow()
    db.add(LoginAttempt(username=user.username, ip=ip, ok=True))
    db.commit()
    login_session(request, user)
    target = safe_next(next)
    # an admin is never sent to a user page and the other way round
    if not target or (target.startswith("/admin") != user.is_admin):
        target = home_for(user)
    return redirect(target)


@router.post("/logout", dependencies=[Depends(check_csrf)])
def logout(request: Request):
    request.session.clear()
    flash(request, "You have been logged out.", "success")
    return redirect("/login")


# ------------------------------------------------------------------- sign up
@router.get("/signup")
def signup_page(request: Request, db: Session = Depends(get_db)):
    user = session_user(request, db)
    if user:
        return redirect(home_for(user))
    return render(request, "public/signup.html", form={})


@router.post("/signup", dependencies=[Depends(check_csrf)])
def signup(request: Request, username: str = Form(""), email: str = Form(""),
           full_name: str = Form(""), password: str = Form(""), password2: str = Form(""),
           db: Session = Depends(get_db)):
    """Self sign-up always creates a normal user. Admins are created with
    'python manage.py create-admin' on the server."""
    username, email, full_name = username.strip(), email.strip().lower(), full_name.strip()[:128]
    form = {"username": username, "email": email, "full_name": full_name}
    errors = {}
    if not USERNAME_RE.match(username):
        errors["username"] = "3-32 characters: letters, numbers, _ . -"
    elif db.scalar(select(User.id).where(func.lower(User.username) == username.lower())):
        errors["username"] = "This username is already taken."
    if not EMAIL_RE.match(email) or len(email) > 255:
        errors["email"] = "Enter a valid e-mail address."
    elif db.scalar(select(User.id).where(User.email == email)):
        errors["email"] = "An account with this e-mail already exists."
    problem = password_problem(password, username)
    if problem:
        errors["password"] = problem
    elif password != password2:
        errors["password2"] = "Passwords do not match."
    if errors:
        return render(request, "public/signup.html", status_code=400, form=form, errors=errors)

    user = User(username=username, email=email, full_name=full_name or username,
                password_hash=hash_password(password), role="user", last_login=utcnow())
    db.add(user)
    db.commit()
    login_session(request, user)
    flash(request, f"Welcome, {user.full_name}! Start by adding your first device.", "success")
    return redirect("/overview")
