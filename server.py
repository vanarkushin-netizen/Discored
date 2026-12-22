import os
import re
import hmac
import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from jose import jwt, JWTError
from pydantic import BaseModel, Field
from sqlalchemy import (
    create_engine, String, Integer, DateTime, Boolean, Text, ForeignKey,
    UniqueConstraint, select, or_, desc
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from sqlalchemy.exc import IntegrityError

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", str(ROOT / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
if not DATABASE_URL:
    DATABASE_URL = "sqlite:///" + str(DATA_DIR / "discored.db")

JWT_SECRET = os.getenv("JWT_SECRET", "").strip()
if not JWT_SECRET:
    JWT_SECRET = secrets.token_urlsafe(48)
JWT_ALGORITHM = "HS256"
TOKEN_HOURS = 168

engine_kwargs = {"pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}
engine = create_engine(DATABASE_URL, **engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "discored_users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(40))
    password_hash: Mapped[str] = mapped_column(String(200))
    avatar_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    bio: Mapped[str] = mapped_column(String(240), default="")
    status: Mapped[str] = mapped_column(String(80), default="В сети")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Community(Base):
    __tablename__ = "discored_communities"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    description: Mapped[str] = mapped_column(String(300), default="")
    owner_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    invite_code: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Membership(Base):
    __tablename__ = "discored_memberships"
    __table_args__ = (UniqueConstraint("community_id", "user_id", name="uq_membership_community_user"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(16), default="member")
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Channel(Base):
    __tablename__ = "discored_channels"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    channel_type: Mapped[str] = mapped_column(String(12), default="text")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Message(Base):
    __tablename__ = "discored_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class DirectMessage(Base):
    __tablename__ = "discored_direct_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    read: Mapped[bool] = mapped_column(Boolean, default=False)


class FriendRequest(Base):
    __tablename__ = "discored_friend_requests"
    __table_args__ = (UniqueConstraint("sender_id", "recipient_id", name="uq_discored_friend_pair"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(12), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class MessageReaction(Base):
    __tablename__ = "discored_message_reactions"
    __table_args__ = (UniqueConstraint("message_id", "user_id", "emoji", name="uq_discored_message_reaction"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    emoji: Mapped[str] = mapped_column(String(16))


Base.metadata.create_all(bind=engine)

app = FastAPI(title="Discored API", version="0.1.0", description="Community messenger")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

bearer = HTTPBearer(auto_error=False)
channel_sockets: dict[int, set[WebSocket]] = {}


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return salt.hex() + ":" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split(":", 1)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, bytes.fromhex(digest_hex))
    except (ValueError, TypeError):
        return False


def make_token(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(user_id), "iat": now, "exp": now + timedelta(hours=TOKEN_HOURS)}, JWT_SECRET, algorithm=JWT_ALGORITHM)


def token_user_id(token: str) -> int:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return int(payload["sub"])
    except (JWTError, KeyError, ValueError, TypeError):
        raise HTTPException(status_code=401, detail="Сессия истекла. Войди снова.")


def current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)) -> User:
    if not credentials:
        raise HTTPException(status_code=401, detail="Нужна авторизация")
    user = db.get(User, token_user_id(credentials.credentials))
    if not user:
        raise HTTPException(status_code=401, detail="Аккаунт не найден")
    return user


def user_payload(user: User) -> dict:
    return {
        "id": user.id, "username": user.username, "display_name": user.display_name,
        "avatar_url": user.avatar_url, "bio": user.bio, "status": user.status,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def message_payload(message: Message, user: User) -> dict:
    return {
        "id": message.id, "channel_id": message.channel_id, "content": message.content,
        "created_at": message.created_at.isoformat(), "author": user_payload(user),
    }


def dm_payload(message: DirectMessage, user: User) -> dict:
    return {
        "id": message.id, "content": message.content, "created_at": message.created_at.isoformat(),
        "sender": user_payload(user), "read": message.read,
    }


def membership_for(db: Session, community_id: int, user_id: int) -> Membership:
    membership = db.scalar(select(Membership).where(
        Membership.community_id == community_id, Membership.user_id == user_id
    ))
    if not membership:
        raise HTTPException(status_code=403, detail="Ты не состоишь в этом сервере")
    return membership


def can_manage(membership: Membership) -> bool:
    return membership.role in ("owner", "admin")


def clean_channel_name(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9а-яА-ЯёЁ_-]+", "-", value.strip().lower()).strip("-")
    if not value:
        raise HTTPException(status_code=400, detail="Укажи название канала")
    return value[:80]


class RegisterBody(BaseModel):
    username: str = Field(min_length=3, max_length=24, pattern=r"^[a-zA-Z0-9_]+$")
    display_name: str = Field(min_length=1, max_length=40)
    password: str = Field(min_length=8, max_length=128)


class LoginBody(BaseModel):
    login: str = Field(min_length=3, max_length=40)
    password: str = Field(min_length=8, max_length=128)


class CommunityBody(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    description: str = Field(default="", max_length=300)


class ChannelBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    channel_type: str = Field(default="text", pattern=r"^(text|voice)$")


class MessageBody(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


class ProfileBody(BaseModel):
    display_name: str = Field(min_length=1, max_length=40)
    bio: str = Field(default="", max_length=240)
    status: str = Field(default="В сети", max_length=80)
    avatar_url: Optional[str] = Field(default=None, max_length=500)


class ReactionBody(BaseModel):
    emoji: str = Field(min_length=1, max_length=8)


@app.get("/health")
def health():
    return {"ok": True, "service": "Discored API", "version": "0.2.0"}


@app.post("/api/auth/register")
def register(body: RegisterBody, db: Session = Depends(get_db)):
    username = body.username.lower()
    if db.scalar(select(User.id).where(User.username == username)):
        raise HTTPException(status_code=409, detail="Это имя пользователя уже занято")
    user = User(username=username, display_name=body.display_name.strip(), password_hash=hash_password(body.password))
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Это имя пользователя уже занято")
    return {"access_token": make_token(user.id), "token_type": "bearer", "user": user_payload(user)}


@app.post("/api/auth/login")
def login(body: LoginBody, db: Session = Depends(get_db)):
    login_value = body.login.strip().lower()
    user = db.scalar(select(User).where(User.username == login_value))
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    return {"access_token": make_token(user.id), "token_type": "bearer", "user": user_payload(user)}


@app.get("/api/me")
def me(user: User = Depends(current_user)):
    return user_payload(user)


@app.put("/api/me")
def update_me(body: ProfileBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    user.display_name = body.display_name.strip()
    user.bio = body.bio.strip()
    user.status = body.status.strip() or "В сети"
    user.avatar_url = body.avatar_url.strip() if body.avatar_url else None
    db.commit()
    db.refresh(user)
    return user_payload(user)


@app.get("/api/users")
def find_users(q: str = Query(default="", max_length=40), db: Session = Depends(get_db), user: User = Depends(current_user)):
    query = q.strip()
    if len(query) < 2:
        return []
    rows = db.scalars(select(User).where(
        User.id != user.id,
        or_(User.username.ilike("%" + query + "%"), User.display_name.ilike("%" + query + "%"))
    ).limit(20)).all()
    return [user_payload(item) for item in rows]


@app.get("/api/servers")
def list_servers(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.execute(
        select(Community, Membership.role)
        .join(Membership, Membership.community_id == Community.id)
        .where(Membership.user_id == user.id)
        .order_by(Community.created_at)
    ).all()
    return [{
        "id": community.id, "name": community.name, "description": community.description,
        "invite_code": community.invite_code, "role": role,
    } for community, role in rows]


@app.post("/api/servers")
def create_server(body: CommunityBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    community = Community(
        name=body.name.strip(), description=body.description.strip(),
        owner_id=user.id, invite_code=secrets.token_urlsafe(8),
    )
    db.add(community)
    db.flush()
    db.add(Membership(community_id=community.id, user_id=user.id, role="owner"))
    db.add(Channel(community_id=community.id, name="общий", channel_type="text"))
    db.add(Channel(community_id=community.id, name="голосовой", channel_type="voice"))
    db.commit()
    db.refresh(community)
    return {
        "id": community.id, "name": community.name, "description": community.description,
        "invite_code": community.invite_code, "role": "owner",
    }


@app.post("/api/servers/join/{invite_code}")
def join_server(invite_code: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    community = db.scalar(select(Community).where(Community.invite_code == invite_code))
    if not community:
        raise HTTPException(status_code=404, detail="Приглашение не найдено или устарело")
    existing = db.scalar(select(Membership).where(
        Membership.community_id == community.id, Membership.user_id == user.id
    ))
    if not existing:
        db.add(Membership(community_id=community.id, user_id=user.id, role="member"))
        db.commit()
    return {"ok": True, "server_id": community.id}


@app.get("/api/servers/{community_id}")
def server_details(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    community = db.get(Community, community_id)
    if not community:
        raise HTTPException(status_code=404, detail="Сервер не найден")
    membership = membership_for(db, community_id, user.id)
    channels = db.scalars(select(Channel).where(Channel.community_id == community_id).order_by(Channel.id)).all()
    member_rows = db.execute(
        select(User, Membership.role).join(Membership, Membership.user_id == User.id)
        .where(Membership.community_id == community_id).order_by(Membership.joined_at)
    ).all()
    return {
        "server": {"id": community.id, "name": community.name, "description": community.description,
                   "invite_code": community.invite_code, "role": membership.role},
        "channels": [{"id": ch.id, "name": ch.name, "type": ch.channel_type} for ch in channels],
        "members": [{"user": user_payload(member), "role": role} for member, role in member_rows],
    }


@app.post("/api/servers/{community_id}/channels")
def create_channel(community_id: int, body: ChannelBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Создавать каналы могут владелец и администраторы")
    channel = Channel(community_id=community_id, name=clean_channel_name(body.name), channel_type=body.channel_type)
    db.add(channel)
    db.commit()
    db.refresh(channel)
    return {"id": channel.id, "name": channel.name, "type": channel.channel_type}


@app.post("/api/servers/{community_id}/invite")
def create_invite(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Создавать приглашения могут администраторы")
    community = db.get(Community, community_id)
    return {"invite_code": community.invite_code}


@app.patch("/api/servers/{community_id}/members/{target_user_id}")
def change_member_role(community_id: int, target_user_id: int, role: str = Query(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    actor = membership_for(db, community_id, user.id)
    if actor.role != "owner":
        raise HTTPException(status_code=403, detail="Роли может менять только владелец сервера")
    if role not in ("admin", "moderator", "member"):
        raise HTTPException(status_code=400, detail="Недопустимая роль")
    target = db.scalar(select(Membership).where(
        Membership.community_id == community_id, Membership.user_id == target_user_id
    ))
    if not target:
        raise HTTPException(status_code=404, detail="Участник не найден")
    target.role = role
    db.commit()
    return {"ok": True, "role": role}


@app.get("/api/channels/{channel_id}/messages")
def channel_messages(channel_id: int, before: Optional[int] = None, limit: int = 60,
                     db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership_for(db, channel.community_id, user.id)
    limit = max(1, min(limit, 100))
    statement = select(Message, User).join(User, User.id == Message.author_id).where(Message.channel_id == channel_id)
    if before:
        statement = statement.where(Message.id < before)
    rows = db.execute(statement.order_by(desc(Message.id)).limit(limit)).all()
    return [message_payload(message, author) for message, author in reversed(rows)]


@app.post("/api/channels/{channel_id}/messages")
async def send_channel_message(channel_id: int, body: MessageBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership_for(db, channel.community_id, user.id)
    content = body.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Пустое сообщение")
    message = Message(channel_id=channel_id, author_id=user.id, content=content)
    db.add(message)
    db.commit()
    db.refresh(message)
    payload = message_payload(message, user)
    for client in list(channel_sockets.get(channel_id, set())):
        try:
            await client.send_json({"type": "message", "message": payload})
        except Exception:
            channel_sockets.get(channel_id, set()).discard(client)
    return payload


@app.get("/api/dms/{other_user_id}")
def get_dm(other_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    other = db.get(User, other_user_id)
    if not other:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    rows = db.execute(
        select(DirectMessage, User).join(User, User.id == DirectMessage.sender_id).where(or_(
            (DirectMessage.sender_id == user.id) & (DirectMessage.recipient_id == other_user_id),
            (DirectMessage.sender_id == other_user_id) & (DirectMessage.recipient_id == user.id),
        )).order_by(DirectMessage.id).limit(200)
    ).all()
    db.query(DirectMessage).filter(DirectMessage.sender_id == other_user_id, DirectMessage.recipient_id == user.id).update({"read": True})
    db.commit()
    return [dm_payload(message, sender) for message, sender in rows]


@app.post("/api/dms/{other_user_id}")
def send_dm(other_user_id: int, body: MessageBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if other_user_id == user.id or not db.get(User, other_user_id):
        raise HTTPException(status_code=404, detail="Получатель не найден")
    content = body.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Пустое сообщение")
    message = DirectMessage(sender_id=user.id, recipient_id=other_user_id, content=content)
    db.add(message)
    db.commit()
    db.refresh(message)
    return dm_payload(message, user)


@app.get("/api/friends")
def list_friends(db: Session = Depends(get_db), user: User = Depends(current_user)):
    accepted = db.execute(
        select(FriendRequest, User).join(
            User, User.id == FriendRequest.recipient_id
        ).where(FriendRequest.sender_id == user.id, FriendRequest.status == "accepted")
    ).all()
    accepted += db.execute(
        select(FriendRequest, User).join(
            User, User.id == FriendRequest.sender_id
        ).where(FriendRequest.recipient_id == user.id, FriendRequest.status == "accepted")
    ).all()
    incoming = db.execute(
        select(FriendRequest, User).join(
            User, User.id == FriendRequest.sender_id
        ).where(FriendRequest.recipient_id == user.id, FriendRequest.status == "pending")
    ).all()
    outgoing = db.execute(
        select(FriendRequest, User).join(
            User, User.id == FriendRequest.recipient_id
        ).where(FriendRequest.sender_id == user.id, FriendRequest.status == "pending")
    ).all()
    unique_friends = {person.id: user_payload(person) for _, person in accepted}
    return {
        "friends": list(unique_friends.values()),
        "incoming": [{"request_id": req.id, "user": user_payload(person)} for req, person in incoming],
        "outgoing": [{"request_id": req.id, "user": user_payload(person)} for req, person in outgoing],
    }


@app.post("/api/friends/{target_user_id}/request")
def send_friend_request(target_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if target_user_id == user.id:
        raise HTTPException(status_code=400, detail="Нельзя добавить самого себя")
    if not db.get(User, target_user_id):
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    existing = db.scalar(select(FriendRequest).where(
        or_(
            (FriendRequest.sender_id == user.id) & (FriendRequest.recipient_id == target_user_id),
            (FriendRequest.sender_id == target_user_id) & (FriendRequest.recipient_id == user.id),
        )
    ))
    if existing:
        if existing.status == "accepted":
            raise HTTPException(status_code=409, detail="Вы уже друзья")
        if existing.sender_id == target_user_id:
            existing.status = "accepted"
            db.commit()
            return {"ok": True, "status": "accepted"}
        raise HTTPException(status_code=409, detail="Заявка уже отправлена")
    db.add(FriendRequest(sender_id=user.id, recipient_id=target_user_id))
    db.commit()
    return {"ok": True, "status": "pending"}


@app.post("/api/friends/{target_user_id}/accept")
def accept_friend_request(target_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    request = db.scalar(select(FriendRequest).where(
        FriendRequest.sender_id == target_user_id,
        FriendRequest.recipient_id == user.id,
        FriendRequest.status == "pending",
    ))
    if not request:
        raise HTTPException(status_code=404, detail="Входящая заявка не найдена")
    request.status = "accepted"
    db.commit()
    return {"ok": True, "status": "accepted"}


@app.delete("/api/friends/{target_user_id}")
def remove_friend_or_request(target_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    request = db.scalar(select(FriendRequest).where(or_(
        (FriendRequest.sender_id == user.id) & (FriendRequest.recipient_id == target_user_id),
        (FriendRequest.sender_id == target_user_id) & (FriendRequest.recipient_id == user.id),
    )))
    if request:
        db.delete(request)
        db.commit()
    return {"ok": True}


@app.get("/api/messages/{message_id}/reactions")
def get_message_reactions(message_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    membership_for(db, channel.community_id, user.id)
    rows = db.execute(
        select(MessageReaction.emoji, MessageReaction.user_id).where(MessageReaction.message_id == message_id)
    ).all()
    grouped = {}
    for emoji, user_id in rows:
        item = grouped.setdefault(emoji, {"emoji": emoji, "count": 0, "mine": False})
        item["count"] += 1
        item["mine"] = item["mine"] or user_id == user.id
    return list(grouped.values())


@app.post("/api/messages/{message_id}/reactions")
def toggle_message_reaction(message_id: int, body: ReactionBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    membership_for(db, channel.community_id, user.id)
    emoji = body.emoji.strip()
    if not emoji:
        raise HTTPException(status_code=400, detail="Укажи реакцию")
    reaction = db.scalar(select(MessageReaction).where(
        MessageReaction.message_id == message_id,
        MessageReaction.user_id == user.id,
        MessageReaction.emoji == emoji,
    ))
    if reaction:
        db.delete(reaction)
    else:
        db.add(MessageReaction(message_id=message_id, user_id=user.id, emoji=emoji))
    db.commit()
    return get_message_reactions(message_id, db, user)


@app.patch("/api/messages/{message_id}")
async def edit_channel_message(message_id: int, body: MessageBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    membership = membership_for(db, channel.community_id, user.id)
    if message.author_id != user.id and membership.role not in ("owner", "admin", "moderator"):
        raise HTTPException(status_code=403, detail="Редактировать можно только свои сообщения")
    message.content = body.content.strip()
    if not message.content:
        raise HTTPException(status_code=400, detail="Сообщение не может быть пустым")
    db.commit()
    db.refresh(message)
    payload = message_payload(message, db.get(User, message.author_id))
    for client in list(channel_sockets.get(channel.id, set())):
        try:
            await client.send_json({"type": "message_edited", "message": payload})
        except Exception:
            channel_sockets.get(channel.id, set()).discard(client)
    return payload


@app.delete("/api/messages/{message_id}")
async def delete_channel_message(message_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    membership = membership_for(db, channel.community_id, user.id)
    if message.author_id != user.id and membership.role not in ("owner", "admin", "moderator"):
        raise HTTPException(status_code=403, detail="Удалять можно только свои сообщения")
    message_id_value, channel_id_value = message.id, message.channel_id
    db.delete(message)
    db.commit()
    for client in list(channel_sockets.get(channel_id_value, set())):
        try:
            await client.send_json({"type": "message_deleted", "message_id": message_id_value})
        except Exception:
            channel_sockets.get(channel_id_value, set()).discard(client)
    return {"ok": True}


@app.websocket("/ws/channels/{channel_id}")
async def channel_socket(websocket: WebSocket, channel_id: int, token: str = Query(...)):
    try:
        user_id = token_user_id(token)
        with SessionLocal() as db:
            channel = db.get(Channel, channel_id)
            membership = db.scalar(select(Membership).where(
                Membership.community_id == (channel.community_id if channel else -1),
                Membership.user_id == user_id,
            )) if channel else None
            user = db.get(User, user_id)
        if not channel or not membership or not user:
            await websocket.close(code=4403)
            return
    except Exception:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    clients = channel_sockets.setdefault(channel_id, set())
    clients.add(websocket)
    try:
        await websocket.send_json({"type": "ready"})
        while True:
            # Client sends typing presence only; messages are sent through the authenticated REST API.
            data = await websocket.receive_json()
            if data.get("type") == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    except Exception:
        try:
            await websocket.close(code=1011)
        except Exception:
            pass
    finally:
        clients.discard(websocket)


app.mount("/", StaticFiles(directory=str(ROOT / "static"), html=True), name="static")
