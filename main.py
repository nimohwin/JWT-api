from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session, select
from datetime import datetime, timedelta
from database.session import get_session
from models.user import User, UserCreate, UserResponse
from models.blacklist import TokenBlacklist
from models.patient import Patient
from auth import (
    hash_password, verify_password, create_access_token, decode_access_token,
    get_current_user, get_current_active_user, oauth2_scheme,
    require_roles, generate_2fa_secret, verify_2fa_code
)

app = FastAPI(title="JWT API", version="1.0.0")

# ============================================================
# AUTHENTICATION ENDPOINTS
# ============================================================

@app.post("/register", response_model=UserResponse, status_code=201)
def register_user(user_data: UserCreate, session: Session = Depends(get_session)):
    if session.exec(select(User).where(User.username == user_data.username)).first():
        raise HTTPException(status_code=409, detail="Username already exists")
    if session.exec(select(User).where(User.email == user_data.email)).first():
        raise HTTPException(status_code=409, detail="Email already exists")

    hashed_pw = hash_password(user_data.password.strip())
    new_user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hashed_pw,
        full_name=user_data.full_name,
        role=user_data.role,
    )
    session.add(new_user)
    session.commit()
    session.refresh(new_user)
    return new_user

@app.post("/login")
def login_user(form_data: OAuth2PasswordRequestForm = Depends(), session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == form_data.username)).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(data={"sub": user.username})
    user.last_login = datetime.utcnow()
    session.add(user)
    session.commit()
    return {"access_token": token, "token_type": "bearer"}

@app.post("/logout")
def logout_user(
    token: str = Depends(oauth2_scheme),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    payload = decode_access_token(token)
    exp = datetime.utcfromtimestamp(payload.get("exp"))

    blacklisted = TokenBlacklist(token=token, expires_at=exp)
    session.add(blacklisted)
    session.commit()
    return {"message": "Successfully logged out and token invalidated"}

# ============================================================
# PROTECTED ENDPOINTS
# ============================================================

@app.get("/users/me", response_model=UserResponse)
def get_current_user_profile(current_user: User = Depends(get_current_active_user)):
    return current_user

# ============================================================
# PASSWORD RESET
# ============================================================

@app.post("/forgot-password")
def forgot_password(email: str, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.email == email)).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    expires = datetime.utcnow() + timedelta(hours=1)
    reset_token = create_access_token(data={"sub": user.username}, expires_delta=timedelta(hours=1))
    return {"reset_token": reset_token, "expires_at": expires}

@app.post("/reset-password")
def reset_password(token: str, new_password: str, session: Session = Depends(get_session)):
    payload = decode_access_token(token)
    username: str = payload.get("sub")
    if username is None:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = session.exec(select(User).where(User.username == username)).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.hashed_password = hash_password(new_password.strip())
    session.add(user)
    session.commit()
    return {"message": "Password reset successful"}

# ============================================================
# PATIENT ENDPOINTS (Role-based access)
# ============================================================

@app.get("/patients", response_model=list[Patient])
def list_patients(
    session: Session = Depends(get_session),
    current_user: User = Depends(require_roles(["doctor", "admin"]))
):
    return session.exec(select(Patient)).all()

@app.get("/patients/{patient_id}", response_model=Patient)
def get_patient(
    patient_id: int,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user)
):
    patient = session.get(Patient, patient_id)
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    if (
        current_user.role == "admin"
        or current_user.id == patient.user_id
        or current_user.id == patient.doctor_id
    ):
        return patient

    raise HTTPException(status_code=403, detail="Not authorized")

# ============================================================
# TWO-FACTOR AUTHENTICATION
# ============================================================

@app.post("/users/enable-2fa")
def enable_2fa(current_user: User = Depends(get_current_user), session: Session = Depends(get_session)):
    if current_user.role != "doctor":
        raise HTTPException(status_code=403, detail="Only doctors can enable 2FA")

    secret = generate_2fa_secret()
    current_user.two_factor_enabled = True
    current_user.two_factor_secret = secret
    session.add(current_user)
    session.commit()
    return {"message": "2FA enabled", "secret": secret}

@app.post("/users/verify-2fa")
def verify_2fa(code: str, current_user: User = Depends(get_current_user)):
    if not current_user.two_factor_enabled or not current_user.two_factor_secret:
        raise HTTPException(status_code=400, detail="2FA not enabled")

    if not verify_2fa_code(current_user.two_factor_secret, code):
        raise HTTPException(status_code=401, detail="Invalid 2FA code")

    return {"message": "2FA verified successfully"}

@app.post("/login-2fa")
def login_with_2fa(username: str, password: str, code: str, session: Session = Depends(get_session)):
    user = session.exec(select(User).where(User.username == username)).first()
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if user.two_factor_enabled:
        if not verify_2fa_code(user.two_factor_secret, code):
            raise HTTPException(status_code=401, detail="Invalid 2FA code")

    token = create_access_token(data={"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}
