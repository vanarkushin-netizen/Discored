import os
import re
import json
import hmac
import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect, Query, UploadFile, File, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from jose import jwt, JWTError
from pydantic import BaseModel, Field
from sqlalchemy import (
    create_engine, String, Integer, DateTime, Boolean, Text, ForeignKey, LargeBinary,
    UniqueConstraint, select, or_, desc, func, inspect
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from sqlalchemy.exc import IntegrityError
from urllib.parse import quote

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


class CommunityRole(Base):
    __tablename__ = "discored_community_roles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(32))
    color: Mapped[str] = mapped_column(String(7), default="#6875f5")
    position: Mapped[int] = mapped_column(Integer, default=0)
    hoist: Mapped[bool] = mapped_column(Boolean, default=False)
    mentionable: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class MembershipCommunityRole(Base):
    __tablename__ = "discored_membership_community_roles"
    __table_args__ = (UniqueConstraint("community_id", "user_id", "role_id", name="uq_discored_member_custom_role"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    role_id: Mapped[int] = mapped_column(ForeignKey("discored_community_roles.id", ondelete="CASCADE"), index=True)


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


class DMGroup(Base):
    __tablename__ = "discored_dm_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(80), default="Новая группа")
    owner_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class DMGroupMember(Base):
    __tablename__ = "discored_dm_group_members"
    group_id: Mapped[int] = mapped_column(ForeignKey("discored_dm_groups.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), primary_key=True)
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_read_message_id: Mapped[int] = mapped_column(Integer, default=0)


class DMGroupMessage(Base):
    __tablename__ = "discored_dm_group_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("discored_dm_groups.id", ondelete="CASCADE"), index=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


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


class UserPresence(Base):
    __tablename__ = "discored_user_presence"
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), primary_key=True)
    last_seen: Mapped[int] = mapped_column(Integer, index=True, default=0)
    presence_status: Mapped[str] = mapped_column(String(12), default="online")


class UserSettings(Base):
    __tablename__ = "discored_user_settings"
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), primary_key=True)
    theme: Mapped[str] = mapped_column(String(16), default="dark")
    compact_mode: Mapped[bool] = mapped_column(Boolean, default=False)
    reduce_motion: Mapped[bool] = mapped_column(Boolean, default=False)


class UserAccountSettings(Base):
    __tablename__ = "discored_user_account_settings"
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), primary_key=True)
    email: Mapped[Optional[str]] = mapped_column(String(254), unique=True, nullable=True, index=True)
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    dm_privacy: Mapped[str] = mapped_column(String(24), default="friends_servers")
    profile_visibility: Mapped[str] = mapped_column(String(24), default="friends_servers")
    allow_friend_requests: Mapped[bool] = mapped_column(Boolean, default=True)
    share_activity: Mapped[bool] = mapped_column(Boolean, default=True)


class CommunitySettings(Base):
    __tablename__ = "discored_community_settings"
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), primary_key=True)
    icon_attachment_id: Mapped[Optional[int]] = mapped_column(ForeignKey("discored_attachments.id", ondelete="SET NULL"), nullable=True)
    banner_attachment_id: Mapped[Optional[int]] = mapped_column(ForeignKey("discored_attachments.id", ondelete="SET NULL"), nullable=True)
    verification_level: Mapped[str] = mapped_column(String(16), default="none")
    default_notifications: Mapped[str] = mapped_column(String(16), default="all")
    allow_member_invites: Mapped[bool] = mapped_column(Boolean, default=True)
    system_channel_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)


class CommunityAdvancedSettings(Base):
    __tablename__ = "discored_community_advanced_settings"
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), primary_key=True)
    payload: Mapped[str] = mapped_column(Text, default="{}")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


class ChannelCategory(Base):
    __tablename__ = "discored_channel_categories"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    position: Mapped[int] = mapped_column(Integer, default=0)


class ChannelCategoryLink(Base):
    __tablename__ = "discored_channel_category_links"
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), primary_key=True)
    category_id: Mapped[int] = mapped_column(ForeignKey("discored_channel_categories.id", ondelete="CASCADE"), index=True)
    position: Mapped[int] = mapped_column(Integer, default=0)



class Attachment(Base):
    __tablename__ = "discored_attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    channel_id: Mapped[Optional[int]] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), nullable=True, index=True)
    message_id: Mapped[Optional[int]] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), nullable=True, index=True)
    purpose: Mapped[str] = mapped_column(String(24), default="channel")
    filename: Mapped[str] = mapped_column(String(160))
    content_type: Mapped[str] = mapped_column(String(80))
    size: Mapped[int] = mapped_column(Integer)
    data: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class CommunityEmoji(Base):
    __tablename__ = "discored_community_emojis"
    __table_args__ = (UniqueConstraint("community_id", "name", name="uq_discored_community_emoji_name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(32))
    attachment_id: Mapped[int] = mapped_column(ForeignKey("discored_attachments.id", ondelete="CASCADE"), unique=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class CommunitySticker(Base):
    __tablename__ = "discored_community_stickers"
    __table_args__ = (UniqueConstraint("community_id", "name", name="uq_discored_community_sticker_name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(String(100), default="")
    attachment_id: Mapped[int] = mapped_column(ForeignKey("discored_attachments.id", ondelete="CASCADE"), unique=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ProfileMedia(Base):
    __tablename__ = "discored_profile_media"
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), primary_key=True)
    banner_attachment_id: Mapped[Optional[int]] = mapped_column(ForeignKey("discored_attachments.id", ondelete="SET NULL"), nullable=True)


class DirectMessageAttachment(Base):
    __tablename__ = "discored_dm_attachments"
    __table_args__ = (UniqueConstraint("dm_message_id", "attachment_id", name="uq_discored_dm_attachment"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dm_message_id: Mapped[int] = mapped_column(ForeignKey("discored_direct_messages.id", ondelete="CASCADE"), index=True)
    attachment_id: Mapped[int] = mapped_column(ForeignKey("discored_attachments.id", ondelete="CASCADE"), index=True)


class DirectMessageUpload(Base):
    __tablename__ = "discored_dm_uploads"
    attachment_id: Mapped[int] = mapped_column(ForeignKey("discored_attachments.id", ondelete="CASCADE"), primary_key=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ChannelSettings(Base):
    __tablename__ = "discored_channel_settings"
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), primary_key=True)
    topic: Mapped[str] = mapped_column(String(300), default="")
    slowmode_seconds: Mapped[int] = mapped_column(Integer, default=0)
    announcement: Mapped[bool] = mapped_column(Boolean, default=False)


class ForumChannelConfig(Base):
    __tablename__ = "discored_forum_channel_config"
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), primary_key=True)
    layout: Mapped[str] = mapped_column(String(12), default="list")
    guidelines: Mapped[str] = mapped_column(String(1000), default="")
    require_tag: Mapped[bool] = mapped_column(Boolean, default=False)


class ForumTag(Base):
    __tablename__ = "discored_forum_tags"
    __table_args__ = (UniqueConstraint("channel_id", "name", name="uq_discored_forum_tag_name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(20))
    emoji: Mapped[str] = mapped_column(String(8), default="")
    position: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class MessageForumTag(Base):
    __tablename__ = "discored_message_forum_tags"
    __table_args__ = (UniqueConstraint("message_id", "tag_id", name="uq_discored_message_forum_tag"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), index=True)
    tag_id: Mapped[int] = mapped_column(ForeignKey("discored_forum_tags.id", ondelete="CASCADE"), index=True)


class AnnouncementFollow(Base):
    __tablename__ = "discored_announcement_follows"
    __table_args__ = (UniqueConstraint("source_channel_id", "follower_channel_id", name="uq_discored_announcement_follow"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    follower_channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AnnouncementMirrorMeta(Base):
    __tablename__ = "discored_announcement_mirror_meta"
    message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), primary_key=True)
    original_message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), index=True)
    source_channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)


class ChannelPermissionOverride(Base):
    __tablename__ = "discored_channel_permission_overrides"
    __table_args__ = (UniqueConstraint("channel_id", "target_type", "target_id", "permission", name="uq_discored_channel_permission"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    target_type: Mapped[str] = mapped_column(String(12))
    target_id: Mapped[str] = mapped_column(String(32))
    permission: Mapped[str] = mapped_column(String(40))
    effect: Mapped[str] = mapped_column(String(8))


class CategoryPermissionOverride(Base):
    __tablename__ = "discored_category_permission_overrides"
    __table_args__ = (UniqueConstraint("category_id", "target_type", "target_id", "permission", name="uq_discored_category_permission"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    category_id: Mapped[int] = mapped_column(ForeignKey("discored_channel_categories.id", ondelete="CASCADE"), index=True)
    target_type: Mapped[str] = mapped_column(String(12))
    target_id: Mapped[str] = mapped_column(String(32))
    permission: Mapped[str] = mapped_column(String(40))
    effect: Mapped[str] = mapped_column(String(8))


class ChannelAccessSettings(Base):
    __tablename__ = "discored_channel_access_settings"
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), primary_key=True)
    is_private: Mapped[bool] = mapped_column(Boolean, default=False)


class ChannelInvite(Base):
    __tablename__ = "discored_channel_invites"
    code: Mapped[str] = mapped_column(String(32), primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, default=0)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ChannelMute(Base):
    __tablename__ = "discored_channel_mutes"
    __table_args__ = (UniqueConstraint("channel_id", "user_id", name="uq_discored_channel_mute"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    muted: Mapped[bool] = mapped_column(Boolean, default=True)


class MessagePin(Base):
    __tablename__ = "discored_message_pins"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), unique=True, index=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    pinned_by: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class SavedMessage(Base):
    __tablename__ = "discored_saved_messages"
    __table_args__ = (UniqueConstraint("user_id", "message_id", name="uq_discored_saved_message"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class MessageThread(Base):
    __tablename__ = "discored_message_threads"
    __table_args__ = (UniqueConstraint("parent_message_id", name="uq_discored_thread_parent"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    parent_message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(100))
    created_by: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    archived: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ThreadReply(Base):
    __tablename__ = "discored_thread_replies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    thread_id: Mapped[int] = mapped_column(ForeignKey("discored_message_threads.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Poll(Base):
    __tablename__ = "discored_polls"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), unique=True, index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    question: Mapped[str] = mapped_column(String(240))
    multiple_choice: Mapped[bool] = mapped_column(Boolean, default=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class PollOption(Base):
    __tablename__ = "discored_poll_options"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    poll_id: Mapped[int] = mapped_column(ForeignKey("discored_polls.id", ondelete="CASCADE"), index=True)
    text: Mapped[str] = mapped_column(String(100))
    position: Mapped[int] = mapped_column(Integer, default=0)


class PollVote(Base):
    __tablename__ = "discored_poll_votes"
    __table_args__ = (UniqueConstraint("poll_id", "option_id", "user_id", name="uq_discored_poll_vote"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    poll_id: Mapped[int] = mapped_column(ForeignKey("discored_polls.id", ondelete="CASCADE"), index=True)
    option_id: Mapped[int] = mapped_column(ForeignKey("discored_poll_options.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ServerModerationAction(Base):
    __tablename__ = "discored_moderation_actions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    target_user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    action: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(300), default="")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ServerBan(Base):
    __tablename__ = "discored_server_bans"
    __table_args__ = (UniqueConstraint("community_id", "user_id", name="uq_discored_server_ban"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    reason: Mapped[str] = mapped_column(String(300), default="")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ServerNickname(Base):
    __tablename__ = "discored_server_nicknames"
    __table_args__ = (UniqueConstraint("community_id", "user_id", name="uq_discored_server_nickname"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    nickname: Mapped[str] = mapped_column(String(40))


class UserBlock(Base):
    __tablename__ = "discored_user_blocks"
    __table_args__ = (UniqueConstraint("blocker_id", "blocked_id", name="uq_discored_user_block"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    blocker_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    blocked_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ChannelReadState(Base):
    __tablename__ = "discored_channel_read_states"
    __table_args__ = (UniqueConstraint("channel_id", "user_id", name="uq_discored_channel_read"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    last_read_message_id: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ScheduledEvent(Base):
    __tablename__ = "discored_scheduled_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    creator_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(String(500), default="")
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    location: Mapped[str] = mapped_column(String(160), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class EventRSVP(Base):
    __tablename__ = "discored_event_rsvps"
    __table_args__ = (UniqueConstraint("event_id", "user_id", name="uq_discored_event_rsvp"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("discored_scheduled_events.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(12), default="interested")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class CommunityWebhook(Base):
    __tablename__ = "discored_community_webhooks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("discored_channels.id", ondelete="CASCADE"), index=True)
    creator_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class WebhookMessageMeta(Base):
    __tablename__ = "discored_webhook_message_meta"
    message_id: Mapped[int] = mapped_column(ForeignKey("discored_messages.id", ondelete="CASCADE"), primary_key=True)
    webhook_id: Mapped[int] = mapped_column(ForeignKey("discored_community_webhooks.id", ondelete="CASCADE"), index=True)
    username: Mapped[str] = mapped_column(String(80))


class Notification(Base):
    __tablename__ = "discored_notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(24))
    title: Mapped[str] = mapped_column(String(100))
    body: Mapped[str] = mapped_column(String(300), default="")
    target: Mapped[str] = mapped_column(String(240), default="")
    is_read: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class UserWallet(Base):
    __tablename__ = "discored_user_wallets"
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), primary_key=True)
    balance: Mapped[int] = mapped_column(Integer, default=500)
    daily_claimed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class OrbsTransaction(Base):
    __tablename__ = "discored_orbs_transactions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    amount: Mapped[int] = mapped_column(Integer)
    balance_after: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(24))
    description: Mapped[str] = mapped_column(String(180), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class CosmeticItem(Base):
    __tablename__ = "discored_cosmetic_items"
    slug: Mapped[str] = mapped_column(String(48), primary_key=True)
    title: Mapped[str] = mapped_column(String(80))
    description: Mapped[str] = mapped_column(String(220), default="")
    kind: Mapped[str] = mapped_column(String(24), index=True)
    price: Mapped[int] = mapped_column(Integer, default=0)
    rarity: Mapped[str] = mapped_column(String(16), default="common")
    style_key: Mapped[str] = mapped_column(String(24), default="aurora")
    nitro_only: Mapped[bool] = mapped_column(Boolean, default=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class UserCosmetic(Base):
    __tablename__ = "discored_user_cosmetics"
    __table_args__ = (UniqueConstraint("user_id", "item_slug", name="uq_discored_user_cosmetic"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    item_slug: Mapped[str] = mapped_column(ForeignKey("discored_cosmetic_items.slug", ondelete="CASCADE"), index=True)
    purchased_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class UserCosmeticLoadout(Base):
    __tablename__ = "discored_user_cosmetic_loadouts"
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), primary_key=True)
    avatar_decoration: Mapped[Optional[str]] = mapped_column(String(48), nullable=True)
    profile_frame: Mapped[Optional[str]] = mapped_column(String(48), nullable=True)
    profile_effect: Mapped[Optional[str]] = mapped_column(String(48), nullable=True)
    nameplate: Mapped[Optional[str]] = mapped_column(String(48), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class NitroSubscription(Base):
    __tablename__ = "discored_nitro_subscriptions"
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), primary_key=True)
    plan: Mapped[str] = mapped_column(String(12), default="basic")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    purchased_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ServerBoost(Base):
    __tablename__ = "discored_server_boosts"
    __table_args__ = (UniqueConstraint("community_id", "user_id", name="uq_discored_server_boost"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    community_id: Mapped[int] = mapped_column(ForeignKey("discored_communities.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("discored_users.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(12), default="orbs")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


Base.metadata.create_all(bind=engine)

# Additive migration for existing deployments that already have a presence table.
with engine.begin() as connection:
    presence_columns = {column["name"] for column in inspect(connection).get_columns("discored_user_presence")}
    if "presence_status" not in presence_columns:
        connection.exec_driver_sql(
            "ALTER TABLE discored_user_presence ADD COLUMN presence_status VARCHAR(12) NOT NULL DEFAULT 'online'"
        )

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
channel_socket_users: dict[WebSocket, int] = {}
voice_room_users: dict[int, set[int]] = {}
dm_sockets: dict[tuple[int, int], set[WebSocket]] = {}
dm_socket_users: dict[WebSocket, int] = {}
dm_group_sockets: dict[int, set[WebSocket]] = {}
dm_group_socket_users: dict[WebSocket, int] = {}


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


MAX_UPLOAD_BYTES = 5 * 1024 * 1024


def safe_filename(value: Optional[str]) -> str:
    name = (value or "file").replace("\\", "/").split("/")[-1].strip()
    name = re.sub(r"[^a-zA-Z0-9а-яА-ЯёЁ._ ()-]+", "_", name)
    return (name[:160] or "file")


async def read_verified_upload(file: UploadFile, image_only: bool = False, max_bytes: int = MAX_UPLOAD_BYTES) -> tuple[bytes, str]:
    filename = safe_filename(file.filename)
    max_bytes = max(1, min(int(max_bytes), 50 * 1024 * 1024))
    data = await file.read(max_bytes + 1)
    await file.close()
    if not data:
        raise HTTPException(status_code=400, detail="Файл пустой")
    if len(data) > max_bytes:
        raise HTTPException(status_code=413, detail=f"Максимальный размер файла — {max(1, max_bytes // (1024 * 1024))} МБ")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        content_type = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        content_type = "image/jpeg"
    elif data.startswith((b"GIF87a", b"GIF89a")):
        content_type = "image/gif"
    elif len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        content_type = "image/webp"
    elif data.startswith(b"%PDF-") and not image_only:
        content_type = "application/pdf"
    elif not image_only and b"\x00" not in data:
        try:
            data.decode("utf-8")
            content_type = "text/plain"
        except UnicodeDecodeError:
            raise HTTPException(status_code=415, detail="Поддерживаются PNG, JPG, GIF, WEBP, PDF и текстовые файлы")
    else:
        raise HTTPException(status_code=415, detail="Поддерживаются PNG, JPG, GIF и WEBP" if image_only else "Неподдерживаемый тип файла")
    return data, content_type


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


def is_discored_admin(user: User) -> bool:
    username = str(user.username or "").strip().casefold().lstrip("@")
    return int(user.id) == 1 or username == "mrmanto"


def require_discored_admin(user: User) -> None:
    if not is_discored_admin(user):
        raise HTTPException(status_code=403, detail="Нет доступа к панели администратора")


def user_payload(user: User, db: Optional[Session] = None) -> dict:
    payload = {
        "id": user.id, "username": user.username, "display_name": user.display_name,
        "avatar_url": user.avatar_url, "bio": user.bio, "status": user.status,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "is_discored_admin": is_discored_admin(user),
    }
    if db is not None:
        payload["cosmetics"] = user_cosmetics_payload(db, user.id)
        subscription = active_nitro(db, user.id)
        payload["nitro"] = {"active": bool(subscription), "plan": subscription.plan if subscription else None}
    return payload


SHOP_CATALOG = [
    ("frame_aurora", "Северное сияние", "Мягкая светящаяся рамка вокруг профиля.", "profile_frame", 650, "rare", "aurora", False),
    ("frame_ember", "Жаркое пламя", "Тёплая огненная окантовка карточки профиля.", "profile_frame", 800, "epic", "ember", False),
    ("frame_nebula", "Туманность", "Космическая рамка с переливом.", "profile_frame", 950, "epic", "nebula", False),
    ("frame_royal", "Королевский контур", "Золотистый профильный контур.", "profile_frame", 1100, "legendary", "royal", False),
    ("avatar_neon", "Неоновое кольцо", "Яркое кольцо вокруг аватара.", "avatar_decoration", 400, "rare", "neon", False),
    ("avatar_orbit", "Орбита", "Маленькие светящиеся орбиты вокруг аватара.", "avatar_decoration", 550, "epic", "orbit", False),
    ("avatar_flora", "Цветение", "Нежное цветочное оформление аватара.", "avatar_decoration", 450, "rare", "flora", False),
    ("avatar_crystal", "Кристалл", "Холодная кристальная окантовка.", "avatar_decoration", 700, "epic", "crystal", False),
    ("effect_stars", "Звёздная пыль", "Лёгкое сияние при открытии профиля.", "profile_effect", 500, "rare", "stars", False),
    ("effect_glitch", "Глитч", "Неоновый цифровой эффект.", "profile_effect", 700, "epic", "glitch", False),
    ("effect_sakura", "Сакура", "Розовое мягкое свечение.", "profile_effect", 650, "epic", "sakura", False),
    ("effect_comet", "Комета", "Космический след на фоне профиля.", "profile_effect", 900, "legendary", "comet", False),
    ("plate_ice", "Ледяное имя", "Холодный градиент за отображаемым именем.", "nameplate", 350, "common", "ice", False),
    ("plate_gold", "Золотое имя", "Золотистая табличка имени.", "nameplate", 600, "rare", "gold", False),
    ("plate_synth", "Synthwave", "Фиолетово-розовая неоновая табличка.", "nameplate", 650, "epic", "synth", False),
    ("nitro_frame", "Nitro: Премиум-контур", "Эксклюзивная рамка профиля для Nitro.", "profile_frame", 0, "legendary", "nitro", True),
    ("nitro_effect", "Nitro: Гиперпространство", "Особый эффект профиля для Nitro.", "profile_effect", 0, "legendary", "hyper", True),
    ("nitro_plate", "Nitro: Импульс", "Премиальная табличка имени.", "nameplate", 0, "legendary", "impulse", True),
    ("avatar_blizzard", "Ледяной вихрь", "Холодные искры вокруг аватара.", "avatar_decoration", 780, "epic", "blizzard", False),
    ("avatar_firefly", "Светлячки", "Мягкие светящиеся огоньки.", "avatar_decoration", 620, "rare", "firefly", False),
    ("avatar_ruby", "Рубиновая корона", "Красные драгоценные акценты.", "avatar_decoration", 990, "legendary", "ruby", False),
    ("avatar_cyber", "Кибер-импульс", "Неоновая кибернетическая окантовка.", "avatar_decoration", 850, "epic", "cyber", False),
    ("frame_moonlight", "Лунный свет", "Серебристая рамка профиля.", "profile_frame", 880, "epic", "moonlight", False),
    ("frame_sakura", "Сакура", "Розовая рамка с лепестками.", "profile_frame", 940, "epic", "sakura", False),
    ("frame_starlight", "Звёздный свет", "Рамка с небесными искрами.", "profile_frame", 1050, "legendary", "starlight", False),
    ("effect_wave", "Волна света", "Переливающийся эффект профиля.", "profile_effect", 740, "rare", "wave", False),
    ("effect_sparks", "Искры", "Светящиеся частицы при просмотре профиля.", "profile_effect", 820, "epic", "sparks", False),
    ("plate_holo", "Голография", "Переливающаяся табличка имени.", "nameplate", 760, "epic", "holo", False),
    ("plate_pulse", "Пульс", "Тонкий неоновый акцент имени.", "nameplate", 520, "rare", "pulse", False),
    ("orbs_celestial", "Celestial Halo", "Эксклюзивное небесное украшение за орбсы.", "avatar_decoration", 1350, "legendary", "celestial", False),
    ("orbs_meteor", "Meteor Trail", "Эксклюзивный след метеора.", "profile_effect", 1550, "legendary", "meteor", False),
    ("orbs_aurora", "Aurora Frame", "Эксклюзивная рамка сияния.", "profile_frame", 1450, "legendary", "aurora", False),
    ("avatar_boba", "Bubble Tea", "Милое украшение с пузырьками и цветными акцентами.", "avatar_decoration", 620, "rare", "boba", False),
]


ORBS_EXCLUSIVE_SLUGS = {"orbs_celestial", "orbs_meteor", "orbs_aurora"}

SHOP_STYLE_META = {
    "aurora": {"color": "green", "theme": "animals_pets"}, "ember": {"color": "red", "theme": "dark_moody"},
    "nebula": {"color": "purple", "theme": "movies_tv"}, "royal": {"color": "gold", "theme": "dark_moody"},
    "neon": {"color": "cyan", "theme": "games"}, "orbit": {"color": "blue", "theme": "movies_tv"},
    "flora": {"color": "pink", "theme": "cute_cozy"}, "crystal": {"color": "blue", "theme": "movies_tv"},
    "stars": {"color": "purple", "theme": "movies_tv"}, "glitch": {"color": "pink", "theme": "games"},
    "sakura": {"color": "pink", "theme": "anime"}, "comet": {"color": "blue", "theme": "movies_tv"},
    "ice": {"color": "blue", "theme": "animals_pets"}, "gold": {"color": "gold", "theme": "movies_tv"},
    "synth": {"color": "pink", "theme": "games"}, "hyper": {"color": "purple", "theme": "games"},
    "impulse": {"color": "pink", "theme": "games"}, "blizzard": {"color": "blue", "theme": "animals_pets"},
    "firefly": {"color": "green", "theme": "animals_pets"}, "ruby": {"color": "red", "theme": "movies_tv"},
    "cyber": {"color": "cyan", "theme": "games"}, "moonlight": {"color": "purple", "theme": "movies_tv"},
    "starlight": {"color": "purple", "theme": "movies_tv"}, "wave": {"color": "cyan", "theme": "animals_pets"},
    "sparks": {"color": "gold", "theme": "movies_tv"}, "holo": {"color": "pink", "theme": "games"},
    "pulse": {"color": "cyan", "theme": "games"}, "celestial": {"color": "purple", "theme": "movies_tv"},
    "meteor": {"color": "orange", "theme": "movies_tv"},
    "boba": {"color": "pink", "theme": "food_drinks"},
}

SHOP_BUNDLES = [
    {"slug": "nebula_bundle", "title": "Nebula Collection",
     "description": "Космическое украшение аватара, рамка и эффект профиля.",
     "items": ["avatar_orbit", "frame_nebula", "effect_stars"], "price": 1650,
     "original_price": 2000, "theme": "movies_tv"},
    {"slug": "sakura_bundle", "title": "Sakura Collection",
     "description": "Цветочное оформление для всего профиля.",
     "items": ["avatar_flora", "effect_sakura", "plate_synth"], "price": 1450,
     "original_price": 1750, "theme": "anime"},
    {"slug": "royal_bundle", "title": "Royal Collection",
     "description": "Золотая рамка, украшение и табличка имени.",
     "items": ["frame_royal", "avatar_crystal", "plate_gold"], "price": 1950,
     "original_price": 2400, "theme": "movies_tv"},
]


def ensure_shop_catalog(db: Session) -> None:
    for slug, title, description, kind, price, rarity, style_key, nitro_only in SHOP_CATALOG:
        if db.get(CosmeticItem, slug) is None:
            db.add(CosmeticItem(
                slug=slug, title=title, description=description, kind=kind,
                price=price, rarity=rarity, style_key=style_key,
                nitro_only=nitro_only, active=True,
            ))
    db.flush()


def ensure_user_wallet(db: Session, user_id: int) -> UserWallet:
    wallet = db.get(UserWallet, user_id)
    if wallet is None:
        wallet = UserWallet(user_id=user_id, balance=500)
        db.add(wallet)
        db.flush()
        db.add(OrbsTransaction(
            user_id=user_id, amount=500, balance_after=500,
            kind="welcome", description="Стартовый баланс Discored",
        ))
        db.flush()
    return wallet



def user_upload_limit(db: Session, user_id: int) -> int:
    subscription = active_nitro(db, user_id)
    if not subscription:
        return MAX_UPLOAD_BYTES
    return 25 * 1024 * 1024 if subscription.plan == "plus" else 10 * 1024 * 1024



def active_nitro(db: Session, user_id: int) -> Optional[NitroSubscription]:
    subscription = db.get(NitroSubscription, user_id)
    if not subscription:
        return None
    expires = subscription.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return subscription if expires > datetime.now(timezone.utc) else None


def user_cosmetics_payload(db: Session, user_id: int) -> dict:
    loadout = db.get(UserCosmeticLoadout, user_id)
    result = {
        "avatar_decoration": None, "profile_frame": None,
        "profile_effect": None, "nameplate": None,
    }
    if not loadout:
        return result
    for kind in result:
        slug = getattr(loadout, kind)
        if not slug:
            continue
        item = db.get(CosmeticItem, slug)
        if item:
            result[kind] = {"slug": item.slug, "style": item.style_key, "title": item.title}
    return result


def wallet_transaction(db: Session, user_id: int, amount: int, balance_after: int, kind: str, description: str) -> None:
    db.add(OrbsTransaction(
        user_id=user_id, amount=amount, balance_after=balance_after,
        kind=kind, description=description[:180],
    ))


def store_snapshot(db: Session, user: User) -> dict:
    ensure_shop_catalog(db)
    wallet = ensure_user_wallet(db, user.id)
    if not db.get(UserCosmeticLoadout, user.id):
        db.add(UserCosmeticLoadout(user_id=user.id))
        db.flush()
    owned_rows = db.scalars(select(UserCosmetic).where(UserCosmetic.user_id == user.id)).all()
    owned = {row.item_slug for row in owned_rows}
    loadout = db.get(UserCosmeticLoadout, user.id)
    equipped = {kind: getattr(loadout, kind) for kind in ("avatar_decoration", "profile_frame", "profile_effect", "nameplate")}
    subscription = active_nitro(db, user.id)
    now = datetime.now(timezone.utc)
    last = wallet.daily_claimed_at
    if last and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    daily_ready = not last or (now - last).total_seconds() >= 86400
    items = db.scalars(select(CosmeticItem).where(CosmeticItem.active == True).order_by(CosmeticItem.kind, CosmeticItem.price)).all()
    transaction_rows = db.scalars(select(OrbsTransaction).where(OrbsTransaction.user_id == user.id).order_by(desc(OrbsTransaction.created_at)).limit(20)).all()
    nitro_expiry = subscription.expires_at.isoformat() if subscription else None
    return {
        "balance": wallet.balance,
        "daily_ready": daily_ready,
        "daily_next_at": (last + timedelta(hours=24)).isoformat() if last and not daily_ready else None,
        "daily_reward": 100,
        "nitro": {"active": bool(subscription), "plan": subscription.plan if subscription else None, "expires_at": nitro_expiry},
        "cosmetics": user_cosmetics_payload(db, user.id),
        "items": [{
            "slug": item.slug, "title": item.title, "description": item.description,
            "kind": item.kind, "price": item.price, "rarity": item.rarity,
            "style": item.style_key, "nitro_only": item.nitro_only,
            "orbs_eligible": not item.nitro_only,
            "orbs_exclusive": item.slug in ORBS_EXCLUSIVE_SLUGS,
            "color": SHOP_STYLE_META.get(item.style_key, {}).get("color", "purple"),
            "theme": SHOP_STYLE_META.get(item.style_key, {}).get("theme", "fantasy"),
            "is_new": item.slug in {"avatar_blizzard", "avatar_firefly", "avatar_ruby", "avatar_cyber", "frame_moonlight", "frame_sakura", "frame_starlight", "effect_wave", "effect_sparks", "plate_holo", "plate_pulse"},
            "owned": item.slug in owned, "equipped": equipped.get(item.kind) == item.slug,
        } for item in items],
        "bundles": [{
            **bundle,
            "owned_count": sum(1 for slug in bundle["items"] if slug in owned),
            "owned": all(slug in owned for slug in bundle["items"]),
            "partially_owned": any(slug in owned for slug in bundle["items"]) and not all(slug in owned for slug in bundle["items"]),
            "items_info": [{
                "slug": item.slug, "title": item.title, "kind": item.kind,
                "style": item.style_key, "nitro_only": item.nitro_only,
            } for slug in bundle["items"] if (item := db.get(CosmeticItem, slug)) is not None],
        } for bundle in SHOP_BUNDLES],
        "transactions": [{
            "id": row.id, "amount": row.amount, "balance_after": row.balance_after,
            "kind": row.kind, "description": row.description,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        } for row in transaction_rows],
    }


def get_user_account_settings(db: Session, user_id: int) -> UserAccountSettings:
    settings = db.get(UserAccountSettings, user_id)
    if settings is None:
        settings = UserAccountSettings(user_id=user_id)
        db.add(settings)
        db.flush()
    return settings


def are_users_friends(db: Session, first_user_id: int, second_user_id: int) -> bool:
    if first_user_id == second_user_id:
        return True
    return bool(db.scalar(select(FriendRequest.id).where(
        FriendRequest.status == "accepted",
        or_(
            (FriendRequest.sender_id == first_user_id) & (FriendRequest.recipient_id == second_user_id),
            (FriendRequest.sender_id == second_user_id) & (FriendRequest.recipient_id == first_user_id),
        ),
    ).limit(1)))


def share_server(db: Session, first_user_id: int, second_user_id: int) -> bool:
    first_server_ids = select(Membership.community_id).where(Membership.user_id == first_user_id)
    return bool(db.scalar(select(Membership.id).where(
        Membership.user_id == second_user_id,
        Membership.community_id.in_(first_server_ids),
    ).limit(1)))


def can_send_direct_message(db: Session, sender_id: int, recipient_id: int) -> bool:
    if sender_id == recipient_id or blocked_either_way(db, sender_id, recipient_id):
        return False
    preferences = get_user_account_settings(db, recipient_id)
    if preferences.dm_privacy == "everyone":
        return True
    if are_users_friends(db, sender_id, recipient_id):
        return True
    if preferences.dm_privacy == "friends_servers":
        return share_server(db, sender_id, recipient_id)
    return False


def attachment_payload(item: Attachment) -> dict:
    return {
        "id": item.id, "filename": item.filename, "content_type": item.content_type,
        "size": item.size, "url": f"/api/attachments/{item.id}",
    }


def message_payload(message: Message, user: User, db: Optional[Session] = None) -> dict:
    attachments = []
    author = user_payload(user, db)
    forum_tags = []
    is_announcement = False
    is_announcement_mirror = False
    if db is not None:
        rows = db.scalars(select(Attachment).where(Attachment.message_id == message.id).order_by(Attachment.id)).all()
        attachments = [attachment_payload(item) for item in rows]
        webhook_meta = db.get(WebhookMessageMeta, message.id)
        if webhook_meta:
            author = dict(author)
            author["display_name"] = webhook_meta.username
            author["is_webhook"] = True
        tag_rows = db.execute(
            select(ForumTag).join(MessageForumTag, MessageForumTag.tag_id == ForumTag.id)
            .where(MessageForumTag.message_id == message.id).order_by(ForumTag.position, ForumTag.id)
        ).scalars().all()
        forum_tags = [{"id": item.id, "name": item.name, "emoji": item.emoji} for item in tag_rows]
        channel_settings = db.get(ChannelSettings, message.channel_id)
        is_announcement = bool(channel_settings and channel_settings.announcement)
        is_announcement_mirror = db.get(AnnouncementMirrorMeta, message.id) is not None
    return {
        "id": message.id, "channel_id": message.channel_id, "content": message.content,
        "created_at": message.created_at.isoformat(), "author": author,
        "attachments": attachments, "forum_tags": forum_tags,
        "is_announcement": is_announcement, "is_announcement_mirror": is_announcement_mirror,
    }


def dm_payload(message: DirectMessage, user: User, db: Optional[Session] = None) -> dict:
    attachments = []
    if db is not None:
        ids = db.scalars(select(DirectMessageAttachment.attachment_id).where(
            DirectMessageAttachment.dm_message_id == message.id
        )).all()
        if ids:
            rows = db.scalars(select(Attachment).where(Attachment.id.in_(ids)).order_by(Attachment.id)).all()
            attachments = [attachment_payload(item) for item in rows]
    return {
        "id": message.id, "content": message.content, "created_at": message.created_at.isoformat(),
        "sender": user_payload(user, db), "read": message.read, "attachments": attachments,
    }


def require_dm_group_member(db: Session, group_id: int, user_id: int) -> DMGroupMember:
    member = db.get(DMGroupMember, (group_id, user_id))
    if not member:
        raise HTTPException(status_code=404, detail="Групповой чат не найден")
    return member


def dm_group_message_payload(message: DMGroupMessage, sender: User) -> dict:
    return {
        "id": message.id,
        "group_id": message.group_id,
        "content": message.content,
        "created_at": message.created_at.isoformat(),
        "sender": user_payload(sender, db),
    }


def dm_group_payload(db: Session, group: DMGroup, viewer_id: int) -> dict:
    member_rows = db.execute(
        select(DMGroupMember, User)
        .join(User, User.id == DMGroupMember.user_id)
        .where(DMGroupMember.group_id == group.id)
        .order_by(DMGroupMember.joined_at, User.id)
    ).all()
    members = [user_payload(person, db) for _, person in member_rows]
    last_message = db.scalar(
        select(DMGroupMessage)
        .where(DMGroupMessage.group_id == group.id)
        .order_by(desc(DMGroupMessage.id))
        .limit(1)
    )
    viewer_member = db.get(DMGroupMember, (group.id, viewer_id))
    return {
        "id": group.id,
        "name": group.name,
        "owner_id": group.owner_id,
        "created_at": group.created_at.isoformat(),
        "members": members,
        "member_count": len(members),
        "last_message": (
            dm_group_message_payload(last_message, db.get(User, last_message.sender_id))
            if last_message and db.get(User, last_message.sender_id) else None
        ),
        "unread": bool(last_message and viewer_member and last_message.id > viewer_member.last_read_message_id and last_message.sender_id != viewer_id),
    }


async def broadcast_dm_group_message(group_id: int, payload: dict) -> None:
    clients = dm_group_sockets.get(group_id, set())
    packet = {"type": "dm_group_message", "message": payload}
    for client in list(clients):
        try:
            await client.send_json(packet)
        except Exception:
            clients.discard(client)
            dm_group_socket_users.pop(client, None)


def membership_for(db: Session, community_id: int, user_id: int) -> Membership:
    membership = db.scalar(select(Membership).where(
        Membership.community_id == community_id, Membership.user_id == user_id
    ))
    if not membership:
        raise HTTPException(status_code=403, detail="Ты не состоишь в этом сервере")
    return membership


def can_manage(membership: Membership) -> bool:
    return membership.role in ("owner", "admin")


def is_server_staff(membership: Membership) -> bool:
    return membership.role in ("owner", "admin", "moderator")


def require_server_member_feature(db: Session, community_id: int, user_id: int, setting_key: str, message: str):
    if setting_key not in SERVER_ADVANCED_DEFAULTS:
        raise HTTPException(status_code=400, detail="Неизвестная настройка функции сервера")
    membership = membership_for(db, community_id, user_id)
    if is_server_staff(membership):
        return membership
    values = load_server_advanced_settings(db, community_id)
    if not values.get(setting_key, True):
        raise HTTPException(status_code=403, detail=message)
    return membership


def enforce_server_message_policy(db: Session, channel: Channel, user: User, content: str):
    membership = membership_for(db, channel.community_id, user.id)
    values = load_server_advanced_settings(db, channel.community_id)
    staff = is_server_staff(membership)
    text = content.strip()
    if len(text) > int(values["max_message_length"]):
        raise HTTPException(status_code=413, detail=f"Максимальная длина сообщения — {values['max_message_length']} символов")
    if not staff and values["new_member_restriction_minutes"]:
        joined_at = membership.joined_at
        if joined_at and joined_at.tzinfo is None:
            joined_at = joined_at.replace(tzinfo=timezone.utc)
        if joined_at:
            elapsed = (datetime.now(timezone.utc) - joined_at).total_seconds()
            wait_seconds = int(values["new_member_restriction_minutes"]) * 60 - elapsed
            if wait_seconds > 0:
                raise HTTPException(status_code=403, detail=f"Для новых участников чат закрыт ещё примерно {int(wait_seconds // 60) + 1} мин.")
    everyone_match = re.search(r"@(everyone|here)\b", text, re.IGNORECASE)
    if not staff and everyone_match and not values["allow_everyone_mentions"]:
        raise HTTPException(status_code=403, detail="Упоминания @everyone и @here отключены настройками сервера")
    mention_count = len(re.findall(r"@(everyone|here)\b|<@!?\d+>", text, re.IGNORECASE))
    if not staff and mention_count > int(values["max_mentions_per_message"]):
        raise HTTPException(status_code=400, detail=f"В одном сообщении разрешено не больше {values['max_mentions_per_message']} упоминаний")
    if not staff and not values["allow_external_links"] and re.search(r"https?://", text, re.IGNORECASE):
        raise HTTPException(status_code=403, detail="Внешние ссылки отключены настройками сервера")
    if not staff and values["block_invite_links"] and re.search(r"(discord\.gg/|discord(?:app)?\.com/invite/|\?invite=)", text, re.IGNORECASE):
        raise HTTPException(status_code=403, detail="Ссылки-приглашения заблокированы настройками сервера")
    if not staff and values["auto_mod_enabled"]:
        blocked = [word.strip().casefold() for word in re.split(r"[,\n;]+", values["blocked_words"]) if word.strip()]
        lowered = text.casefold()
        if any(word in lowered for word in blocked):
            raise HTTPException(status_code=400, detail="Сообщение содержит слово, запрещённое фильтром сервера")
        if values["repeat_message_protection"]:
            last = db.scalar(select(Message).where(
                Message.channel_id == channel.id, Message.author_id == user.id
            ).order_by(desc(Message.created_at)).limit(1))
            if last and last.content.strip().casefold() == lowered:
                last_at = last.created_at if last.created_at.tzinfo else last.created_at.replace(tzinfo=timezone.utc)
                age = (datetime.now(timezone.utc) - last_at).total_seconds()
                if age <= int(values["duplicate_window_seconds"]):
                    raise HTTPException(status_code=429, detail="Не отправляй одно и то же сообщение несколько раз подряд")

CHANNEL_PERMISSION_LABELS = {
    "view_channel": "Просматривать канал",
    "manage_channel": "Управлять каналом",
    "manage_permissions": "Управлять правами доступа",
    "send_messages": "Отправлять сообщения",
    "attach_files": "Прикреплять файлы",
    "embed_links": "Встраивать ссылки",
    "add_reactions": "Добавлять реакции",
    "read_history": "Читать историю сообщений",
    "manage_messages": "Управлять сообщениями",
    "create_invite": "Создавать приглашения",
}
CHANNEL_PERMISSION_DEFAULTS = {
    "view_channel": True, "manage_channel": False, "manage_permissions": False,
    "send_messages": True, "attach_files": True, "embed_links": True,
    "add_reactions": True, "read_history": True, "manage_messages": False,
    "create_invite": False,
}


def channel_category_id(db: Session, channel_id: int) -> Optional[int]:
    link = db.get(ChannelCategoryLink, channel_id)
    return link.category_id if link else None


def channel_permission_effect(db: Session, channel: Channel, membership: Membership, user_id: int, permission: str) -> str:
    if membership.role in ("owner", "admin"):
        return "allow"
    if permission not in CHANNEL_PERMISSION_DEFAULTS:
        return "deny"
    category_id = channel_category_id(db, channel.id)
    sources = []
    # Channel-specific overrides take precedence over category permissions.
    sources.append(("channel", channel.id))
    if category_id:
        sources.append(("category", category_id))
    for source_index, (resource, resource_id) in enumerate(sources):
        model = ChannelPermissionOverride if resource == "channel" else CategoryPermissionOverride
        id_field = model.channel_id if resource == "channel" else model.category_id
        custom_role_ids = db.scalars(select(MembershipCommunityRole.role_id).where(
            MembershipCommunityRole.community_id == channel.community_id,
            MembershipCommunityRole.user_id == user_id,
        )).all()
        targets = [("user", str(user_id))]
        targets.extend(("role", str(role_id)) for role_id in custom_role_ids)
        targets.append(("role", membership.role))
        if resource == "channel" or not (permission == "view_channel" and channel_is_private(db, channel.id)):
            targets.append(("role", "everyone"))
        for target_type, target_id in targets:
            item = db.scalar(select(model).where(
                id_field == resource_id,
                model.target_type == target_type,
                model.target_id == target_id,
                model.permission == permission,
            ))
            if item:
                return item.effect
    if permission == "view_channel" and channel_is_private(db, channel.id):
        return "deny"
    return "allow" if CHANNEL_PERMISSION_DEFAULTS[permission] else "deny"


def channel_permission_allowed(db: Session, channel: Channel, membership: Membership, user_id: int, permission: str) -> bool:
    return channel_permission_effect(db, channel, membership, user_id, permission) != "deny"


def require_channel_permission(db: Session, channel: Channel, user_id: int, permission: str, message: Optional[str] = None) -> Membership:
    membership = membership_for(db, channel.community_id, user_id)
    if not channel_permission_allowed(db, channel, membership, user_id, permission):
        raise HTTPException(status_code=403, detail=message or "У тебя нет права для этого действия в канале")
    return membership


def can_manage_channel_settings(db: Session, channel: Channel, membership: Membership, user_id: int) -> bool:
    return can_manage(membership) or channel_permission_allowed(db, channel, membership, user_id, "manage_channel")


def require_channel_manager(db: Session, channel: Channel, user: User) -> Membership:
    membership = membership_for(db, channel.community_id, user.id)
    if not can_manage_channel_settings(db, channel, membership, user.id):
        raise HTTPException(status_code=403, detail="Нужно право «Управлять каналом»")
    return membership


def channel_is_private(db: Session, channel_id: int) -> bool:
    settings = db.get(ChannelAccessSettings, channel_id)
    return bool(settings and settings.is_private)


def require_moderator(db: Session, community_id: int, actor_id: int, target_user_id: Optional[int] = None) -> tuple[Membership, Optional[Membership]]:
    actor = membership_for(db, community_id, actor_id)
    if actor.role not in ("owner", "admin", "moderator"):
        raise HTTPException(status_code=403, detail="Недостаточно прав")
    target = None
    if target_user_id is not None:
        target = db.scalar(select(Membership).where(
            Membership.community_id == community_id, Membership.user_id == target_user_id
        ))
        if not target:
            raise HTTPException(status_code=404, detail="Участник не найден")
        power = {"member": 1, "moderator": 2, "admin": 3, "owner": 4}
        if target_user_id == actor_id or target.role == "owner" or power.get(actor.role, 0) <= power.get(target.role, 0):
            raise HTTPException(status_code=403, detail="Нельзя применить действие к этому участнику")
    return actor, target


def notify_user(db: Session, user_id: int, kind: str, title: str, body: str = "", target: str = ""):
    if user_id:
        db.add(Notification(user_id=user_id, kind=kind, title=title[:100], body=body[:300], target=target[:240]))


def blocked_either_way(db: Session, first_id: int, second_id: int) -> bool:
    return bool(db.scalar(select(UserBlock.id).where(or_(
        (UserBlock.blocker_id == first_id) & (UserBlock.blocked_id == second_id),
        (UserBlock.blocker_id == second_id) & (UserBlock.blocked_id == first_id),
    ))))


def clean_channel_name(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9а-яА-ЯёЁ_-]+", "-", value.strip().lower()).strip("-")
    if not value:
        raise HTTPException(status_code=400, detail="Укажи название канала")
    return value[:80]


class RegisterBody(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    username: str = Field(min_length=2, max_length=24, pattern=r"^[a-zA-Z0-9._]+$")
    display_name: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=8, max_length=128)


class LoginBody(BaseModel):
    login: str = Field(min_length=2, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class AccountUpdateBody(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    username: str = Field(min_length=2, max_length=24, pattern=r"^[a-zA-Z0-9._]+$")
    current_password: str = Field(min_length=8, max_length=128)


class PrivacySettingsBody(BaseModel):
    dm_privacy: str = Field(pattern=r"^(everyone|friends_servers|friends_only)$")
    profile_visibility: str = Field(pattern=r"^(friends_servers|friends_only)$")
    allow_friend_requests: bool = True
    share_activity: bool = True


class CommunityBody(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    description: str = Field(default="", max_length=300)
    template: str = Field(default="friends", pattern=r"^(friends|community)$")


class ChannelBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    channel_type: str = Field(default="text", pattern=r"^(text|voice|forum)$")
    category_id: Optional[int] = None


class MessageBody(BaseModel):
    content: str = Field(min_length=1, max_length=2000)
    attachment_ids: list[int] = Field(default_factory=list, max_length=5)
    tag_ids: list[int] = Field(default_factory=list, max_length=5)


class ForumConfigBody(BaseModel):
    layout: str = Field(default="list", pattern=r"^(list|gallery)$")
    guidelines: str = Field(default="", max_length=1000)
    require_tag: bool = False


class ForumTagBody(BaseModel):
    name: str = Field(min_length=1, max_length=20)
    emoji: str = Field(default="", max_length=8)


class AnnouncementFollowBody(BaseModel):
    follower_channel_id: int = Field(gt=0)


class DMGroupCreateBody(BaseModel):
    name: str = Field(default="Новая группа", min_length=1, max_length=80)
    user_ids: list[int] = Field(min_length=2, max_length=9)


class DMGroupMemberBody(BaseModel):
    user_id: int


class DMGroupNameBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)


class DMGroupMessageBody(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


class ProfileBody(BaseModel):
    display_name: str = Field(min_length=1, max_length=40)
    bio: str = Field(default="", max_length=240)
    status: str = Field(default="В сети", max_length=80)
    avatar_url: Optional[str] = Field(default=None, max_length=500)


class ReactionBody(BaseModel):
    emoji: str = Field(min_length=1, max_length=8)


class ServerSettingsBody(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    description: str = Field(default="", max_length=300)
    verification_level: str = Field(default="none", pattern=r"^(none|low|medium|high)$")
    default_notifications: str = Field(default="all", pattern=r"^(all|mentions)$")
    allow_member_invites: bool = True


class ServerAdvancedSettingsBody(BaseModel):
    settings: dict[str, object] = Field(default_factory=dict)


SERVER_ADVANCED_DEFAULTS = {
    # Welcome and server presentation (10)
    "welcome_enabled": False,
    "welcome_message": "Добро пожаловать, {user}!",
    "welcome_channel_id": 0,
    "leave_enabled": False,
    "leave_message": "{user} покинул сервер.",
    "leave_channel_id": 0,
    "server_language": "ru",
    "show_member_count": True,
    "show_online_count": True,
    "default_slowmode_seconds": 0,
    # Messages and channel features (10)
    "allow_member_attachments": True,
    "allow_images": True,
    "allow_documents": True,
    "allow_gifs": True,
    "allow_embeds": True,
    "allow_member_reactions": True,
    "allow_member_polls": True,
    "allow_member_threads": True,
    "allow_member_events": True,
    "max_message_length": 2000,
    # Safety and automod (10)
    "max_attachment_size_mb": 5,
    "max_mentions_per_message": 5,
    "allow_everyone_mentions": False,
    "allow_external_links": True,
    "block_invite_links": False,
    "auto_mod_enabled": False,
    "blocked_words": "",
    "repeat_message_protection": False,
    "duplicate_window_seconds": 10,
    "new_member_restriction_minutes": 0,
    # Member management (10)
    "allow_member_nicknames": True,
    "notify_member_joins": False,
    "notify_member_leaves": False,
    "show_member_presence": True,
    "show_member_join_dates": False,
    "member_list_sort": "activity",
    "allow_member_message_editing": True,
    "allow_member_message_deleting": True,
    "allow_member_pinning": True,
    "allow_member_status": True,
    # Invites and community (10)
    "invite_default_expiry_hours": 24,
    "invite_default_max_uses": 0,
    "allow_permanent_invites": True,
    "require_rules_acceptance": False,
    "server_rules_text": "",
    "welcome_screen_enabled": False,
    "welcome_screen_title": "Добро пожаловать!",
    "welcome_screen_description": "",
    "moderation_log_enabled": True,
    "show_channel_topics": True,
    # Discovery directory
    "discoverable": False,
    "discovery_category": "community",
}

SERVER_ADVANCED_RANGES = {
    "welcome_channel_id": (0, 2147483647),
    "leave_channel_id": (0, 2147483647),
    "default_slowmode_seconds": (0, 21600),
    "max_message_length": (20, 2000),
    "max_attachment_size_mb": (1, 5),
    "max_mentions_per_message": (0, 20),
    "duplicate_window_seconds": (2, 120),
    "new_member_restriction_minutes": (0, 1440),
    "invite_default_expiry_hours": (0, 8760),
    "invite_default_max_uses": (0, 100),
}

SERVER_ADVANCED_TEXT_LIMITS = {
    "welcome_message": 300,
    "leave_message": 300,
    "blocked_words": 1000,
    "server_rules_text": 3000,
    "welcome_screen_title": 80,
    "welcome_screen_description": 500,
}

SERVER_ADVANCED_ENUMS = {
    "server_language": {"ru", "en", "fi"},
    "member_list_sort": {"activity", "name", "newest"},
    "discovery_category": {"community", "gaming", "creators", "study", "support", "other"},
}


def load_server_advanced_settings(db: Session, community_id: int) -> dict:
    row = db.get(CommunityAdvancedSettings, community_id)
    values = dict(SERVER_ADVANCED_DEFAULTS)
    if row and row.payload:
        try:
            stored = json.loads(row.payload)
            if isinstance(stored, dict):
                values.update({key: value for key, value in stored.items() if key in SERVER_ADVANCED_DEFAULTS})
        except (TypeError, ValueError):
            pass
    return values


def validate_server_advanced_settings(payload: dict, db: Session, community_id: int) -> dict:
    if not isinstance(payload, dict) or len(payload) > len(SERVER_ADVANCED_DEFAULTS):
        raise HTTPException(status_code=400, detail="Некорректный набор настроек сервера")
    clean = {}
    for key, value in payload.items():
        if key not in SERVER_ADVANCED_DEFAULTS:
            raise HTTPException(status_code=400, detail=f"Неизвестная настройка: {key}")
        default = SERVER_ADVANCED_DEFAULTS[key]
        if isinstance(default, bool):
            if type(value) is not bool:
                raise HTTPException(status_code=422, detail=f"Для {key} требуется переключатель")
        elif isinstance(default, int):
            if type(value) is not int:
                raise HTTPException(status_code=422, detail=f"Для {key} требуется целое число")
            low, high = SERVER_ADVANCED_RANGES[key]
            if value < low or value > high:
                raise HTTPException(status_code=422, detail=f"Значение {key} должно быть от {low} до {high}")
        elif isinstance(default, str):
            if not isinstance(value, str):
                raise HTTPException(status_code=422, detail=f"Для {key} требуется текст")
            if len(value) > SERVER_ADVANCED_TEXT_LIMITS.get(key, 100):
                raise HTTPException(status_code=422, detail=f"Слишком длинное значение {key}")
        if key in SERVER_ADVANCED_ENUMS and value not in SERVER_ADVANCED_ENUMS[key]:
            raise HTTPException(status_code=422, detail=f"Недопустимое значение {key}")
        if key in ("welcome_channel_id", "leave_channel_id") and value:
            channel = db.get(Channel, value)
            if not channel or channel.community_id != community_id:
                raise HTTPException(status_code=422, detail="Канал должен принадлежать этому серверу")
        clean[key] = value
    return clean


class CategoryBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)


class ChannelUpdateBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    category_id: Optional[int] = None


class UserSettingsBody(BaseModel):
    theme: str = Field(default="dark", pattern=r"^(dark|light|midnight)$")
    compact_mode: bool = False
    reduce_motion: bool = False


class ChangePasswordBody(BaseModel):
    current_password: str = Field(min_length=8, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class ChannelSettingsBody(BaseModel):
    topic: str = Field(default="", max_length=300)
    slowmode_seconds: int = Field(default=0, ge=0, le=21600)
    announcement: bool = False

class ChannelPermissionBody(BaseModel):
    target_type: str = Field(pattern=r"^(role|user)$")
    target_id: str = Field(min_length=1, max_length=32)
    permission: str = Field(min_length=1, max_length=40)
    effect: str = Field(pattern=r"^(allow|deny|inherit)$")


class ChannelPrivateBody(BaseModel):
    enabled: bool


class ChannelInviteBody(BaseModel):
    max_age_hours: int = Field(default=24, ge=0, le=8760)
    max_uses: int = Field(default=0, ge=0, le=100)


class ChannelPositionBody(BaseModel):
    category_id: Optional[int] = None
    position: int = Field(ge=0, le=10000)

class ChannelCloneBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)


class CategoryPositionBody(BaseModel):
    position: int = Field(ge=0, le=10000)


class ThreadBody(BaseModel):
    title: str = Field(min_length=1, max_length=100)


class ThreadReplyBody(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


class PollBody(BaseModel):
    question: str = Field(min_length=3, max_length=240)
    options: list[str] = Field(min_length=2, max_length=8)
    multiple_choice: bool = False
    duration_hours: int = Field(default=24, ge=1, le=720)


class PollVoteBody(BaseModel):
    option_ids: list[int] = Field(min_length=1, max_length=8)


class ModerationBody(BaseModel):
    action: str = Field(pattern=r"^(warn|timeout|kick|ban|unban)$")
    reason: str = Field(default="", max_length=300)
    duration_hours: int = Field(default=24, ge=0, le=720)


class NicknameBody(BaseModel):
    nickname: str = Field(default="", max_length=40)


class ScheduledEventBody(BaseModel):
    title: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    starts_at: datetime
    location: str = Field(default="", max_length=160)


class EventRSVPBody(BaseModel):
    status: str = Field(pattern=r"^(interested|going|not_interested)$")


class CommunityRoleBody(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    color: str = Field(default="#6875f5", pattern=r"^#[0-9a-fA-F]{6}$")
    hoist: bool = False
    mentionable: bool = False


class MemberCommunityRolesBody(BaseModel):
    role_ids: list[int] = Field(default_factory=list, max_length=100)



@app.get("/api/shop")
def get_shop(db: Session = Depends(get_db), user: User = Depends(current_user)):
    payload = store_snapshot(db, user)
    db.commit()
    return payload


@app.get("/api/me/economy")
def get_my_economy(db: Session = Depends(get_db), user: User = Depends(current_user)):
    wallet = ensure_user_wallet(db, user.id)
    subscription = active_nitro(db, user.id)
    history = db.scalars(select(OrbsTransaction).where(OrbsTransaction.user_id == user.id).order_by(desc(OrbsTransaction.created_at)).limit(30)).all()
    db.commit()
    return {
        "balance": wallet.balance,
        "nitro": {"active": bool(subscription), "plan": subscription.plan if subscription else None, "expires_at": subscription.expires_at.isoformat() if subscription else None},
        "transactions": [{"id": row.id, "amount": row.amount, "balance_after": row.balance_after, "kind": row.kind, "description": row.description, "created_at": row.created_at.isoformat() if row.created_at else None} for row in history],
    }


@app.post("/api/shop/daily")
def claim_daily_orbs(db: Session = Depends(get_db), user: User = Depends(current_user)):
    wallet = ensure_user_wallet(db, user.id)
    now = datetime.now(timezone.utc)
    last = wallet.daily_claimed_at
    if last and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    if last and (now - last).total_seconds() < 86400:
        remaining = max(1, int(86400 - (now - last).total_seconds()))
        raise HTTPException(status_code=429, detail=f"Ежедневные орбсы уже получены. Попробуй снова через {remaining // 3600} ч {(remaining % 3600) // 60} мин.")
    wallet.balance += 100
    wallet.daily_claimed_at = now
    wallet_transaction(db, user.id, 100, wallet.balance, "daily", "Ежедневная награда")
    db.commit()
    return {"ok": True, "reward": 100, "balance": wallet.balance}


@app.post("/api/shop/items/{item_slug}/purchase")
def purchase_cosmetic(item_slug: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    ensure_shop_catalog(db)
    item = db.get(CosmeticItem, item_slug)
    if not item or not item.active:
        raise HTTPException(status_code=404, detail="Предмет не найден")
    if item.nitro_only:
        if not active_nitro(db, user.id):
            raise HTTPException(status_code=403, detail="Этот предмет доступен только с активным Nitro")
    if db.scalar(select(UserCosmetic.id).where(UserCosmetic.user_id == user.id, UserCosmetic.item_slug == item_slug)):
        raise HTTPException(status_code=409, detail="Этот предмет уже есть в коллекции")
    wallet = ensure_user_wallet(db, user.id)
    if wallet.balance < item.price:
        raise HTTPException(status_code=400, detail="Недостаточно орбсов")
    wallet.balance -= item.price
    db.add(UserCosmetic(user_id=user.id, item_slug=item_slug))
    wallet_transaction(db, user.id, -item.price, wallet.balance, "purchase", f"Покупка: {item.title}")
    db.commit()
    return {"ok": True, "balance": wallet.balance, "item": item.slug}


@app.post("/api/shop/bundles/{bundle_slug}/purchase")
def purchase_shop_bundle(bundle_slug: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    bundle = next((row for row in SHOP_BUNDLES if row["slug"] == bundle_slug), None)
    if not bundle:
        raise HTTPException(status_code=404, detail="Набор не найден")
    ensure_shop_catalog(db)
    items = [db.get(CosmeticItem, slug) for slug in bundle["items"]]
    if any(item is None or not item.active for item in items):
        raise HTTPException(status_code=404, detail="В наборе есть недоступные предметы")
    owned = set(db.scalars(select(UserCosmetic.item_slug).where(UserCosmetic.user_id == user.id)).all())
    if any(item.slug in owned for item in items):
        raise HTTPException(status_code=409, detail="Часть предметов этого набора у тебя уже есть")
    if any(item.nitro_only for item in items) and not active_nitro(db, user.id):
        raise HTTPException(status_code=403, detail="Для этого набора нужен активный Nitro")
    wallet = ensure_user_wallet(db, user.id)
    price = int(bundle["price"])
    if wallet.balance < price:
        raise HTTPException(status_code=400, detail="Недостаточно орбсов")
    wallet.balance -= price
    for item in items:
        db.add(UserCosmetic(user_id=user.id, item_slug=item.slug))
    wallet_transaction(db, user.id, -price, wallet.balance, "bundle", f"Покупка набора: {bundle['title']}")
    db.commit()
    return {"ok": True, "balance": wallet.balance, "bundle": bundle_slug, "items": bundle["items"]}


@app.post("/api/shop/equip")
def equip_cosmetic(body: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    kind = str(body.get("kind") or "").strip()
    slug = body.get("item_slug")
    fields = {"avatar_decoration", "profile_frame", "profile_effect", "nameplate"}
    if kind not in fields:
        raise HTTPException(status_code=422, detail="Неизвестный тип косметики")
    loadout = db.get(UserCosmeticLoadout, user.id)
    if loadout is None:
        loadout = UserCosmeticLoadout(user_id=user.id)
        db.add(loadout)
        db.flush()
    if slug:
        item = db.get(CosmeticItem, str(slug))
        owned = db.scalar(select(UserCosmetic.id).where(UserCosmetic.user_id == user.id, UserCosmetic.item_slug == str(slug)))
        if not item or item.kind != kind or not owned:
            raise HTTPException(status_code=403, detail="Сначала получи этот предмет в магазине")
        if item.nitro_only and not active_nitro(db, user.id):
            raise HTTPException(status_code=403, detail="Для этого предмета нужен активный Nitro")
    setattr(loadout, kind, str(slug) if slug else None)
    loadout.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"ok": True, "cosmetics": user_cosmetics_payload(db, user.id)}


NITRO_PLANS = {"basic": {"price": 2200, "title": "Nitro Basic"}, "plus": {"price": 3800, "title": "Nitro"}}


@app.post("/api/nitro/subscribe")
def subscribe_nitro(body: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    plan = str(body.get("plan") or "").lower()
    if plan not in NITRO_PLANS:
        raise HTTPException(status_code=422, detail="Выбери Nitro Basic или Nitro")
    wallet = ensure_user_wallet(db, user.id)
    price = NITRO_PLANS[plan]["price"]
    if wallet.balance < price:
        raise HTTPException(status_code=400, detail="Недостаточно орбсов для Nitro")
    now = datetime.now(timezone.utc)
    existing = db.get(NitroSubscription, user.id)
    current_expiry = existing.expires_at if existing else now
    if current_expiry.tzinfo is None:
        current_expiry = current_expiry.replace(tzinfo=timezone.utc)
    start = current_expiry if current_expiry > now else now
    expires = start + timedelta(days=30)
    wallet.balance -= price
    if existing:
        existing.plan = plan
        existing.expires_at = expires
        existing.purchased_at = now
    else:
        db.add(NitroSubscription(user_id=user.id, plan=plan, expires_at=expires, purchased_at=now))
    if plan != "plus":
        db.query(ServerBoost).filter(ServerBoost.user_id == user.id, ServerBoost.source == "nitro").delete(synchronize_session=False)
    else:
        nitro_boosts = db.scalars(select(ServerBoost).where(ServerBoost.user_id == user.id, ServerBoost.source == "nitro")).all()
        for boost in nitro_boosts:
            boost.expires_at = expires
    wallet_transaction(db, user.id, -price, wallet.balance, "nitro", f"{NITRO_PLANS[plan]['title']} на 30 дней")
    db.commit()
    return {"ok": True, "balance": wallet.balance, "plan": plan, "expires_at": expires.isoformat()}



def admin_item_payload(item: CosmeticItem) -> dict:
    return {
        "slug": item.slug, "title": item.title, "description": item.description,
        "kind": item.kind, "price": item.price, "rarity": item.rarity,
        "style": item.style_key, "nitro_only": item.nitro_only, "active": item.active,
    }


def admin_user_payload(db: Session, user: User) -> dict:
    wallet = db.get(UserWallet, user.id)
    subscription = active_nitro(db, user.id)
    return {
        "id": user.id, "username": user.username, "display_name": user.display_name,
        "balance": wallet.balance if wallet else 0,
        "nitro": {"active": bool(subscription), "plan": subscription.plan if subscription else None,
                  "expires_at": subscription.expires_at.isoformat() if subscription else None},
    }


def validate_admin_item(body: dict, existing: Optional[CosmeticItem] = None) -> dict:
    kinds = {"avatar_decoration", "profile_frame", "profile_effect", "nameplate"}
    rarities = {"common", "rare", "epic", "legendary"}
    current = {
        "title": existing.title if existing else "",
        "description": existing.description if existing else "",
        "kind": existing.kind if existing else "avatar_decoration",
        "price": existing.price if existing else 0,
        "rarity": existing.rarity if existing else "common",
        "style": existing.style_key if existing else "aurora",
        "nitro_only": existing.nitro_only if existing else False,
        "active": existing.active if existing else True,
    }
    for key in current:
        if key in body:
            current[key] = body[key]
    current["title"] = str(current["title"] or "").strip()
    current["description"] = str(current["description"] or "").strip()
    current["kind"] = str(current["kind"] or "")
    current["rarity"] = str(current["rarity"] or "")
    current["style"] = str(current["style"] or "").strip().lower()
    if not current["title"] or len(current["title"]) > 80:
        raise HTTPException(status_code=422, detail="Название предмета: от 1 до 80 символов")
    if len(current["description"]) > 220:
        raise HTTPException(status_code=422, detail="Описание не должно превышать 220 символов")
    if current["kind"] not in kinds:
        raise HTTPException(status_code=422, detail="Неизвестная категория предмета")
    if current["rarity"] not in rarities:
        raise HTTPException(status_code=422, detail="Неизвестная редкость предмета")
    try:
        current["price"] = int(current["price"])
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="Цена должна быть целым числом")
    if current["price"] < 0 or current["price"] > 10_000_000:
        raise HTTPException(status_code=422, detail="Цена должна быть от 0 до 10 000 000 орбсов")
    if not re.fullmatch(r"[a-z0-9_-]{2,24}", current["style"]):
        raise HTTPException(status_code=422, detail="Стиль: 2–24 символа a-z, 0-9, _ или -")
    current["nitro_only"] = bool(current["nitro_only"])
    current["active"] = bool(current["active"])
    return current


@app.get("/api/admin/overview")
def admin_overview(db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_discored_admin(user)
    ensure_shop_catalog(db)
    items = db.scalars(select(CosmeticItem).order_by(CosmeticItem.created_at.desc())).all()
    users = db.scalars(select(User).order_by(User.id.desc()).limit(25)).all()
    active_subscriptions = db.scalars(select(NitroSubscription)).all()
    now = datetime.now(timezone.utc)
    db.commit()
    active_nitro_count = 0
    for subscription in active_subscriptions:
        expiry = subscription.expires_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry > now:
            active_nitro_count += 1
    user_count = db.scalar(select(func.count(User.id))) or 0
    item_count = len([item for item in items if item.active])
    return {
        "stats": {"users": user_count, "active_items": item_count, "total_items": len(items),
                  "active_nitro": active_nitro_count},
        "items": [admin_item_payload(item) for item in items],
        "users": [admin_user_payload(db, row) for row in users],
    }


@app.get("/api/admin/users")
def admin_search_users(query: str = Query(default="", max_length=80),
                       db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_discored_admin(user)
    search = query.strip().lstrip("@")
    statement = select(User).order_by(User.id.desc()).limit(50)
    if search:
        if search.isdigit():
            statement = select(User).where(User.id == int(search)).limit(50)
        else:
            pattern = f"%{search}%"
            statement = select(User).where(or_(User.username.ilike(pattern),
                                               User.display_name.ilike(pattern))).order_by(User.id.desc()).limit(50)
    rows = db.scalars(statement).all()
    return {"users": [admin_user_payload(db, row) for row in rows]}


@app.post("/api/admin/items")
def admin_create_item(body: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_discored_admin(user)
    slug = str(body.get("slug") or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9_-]{2,48}", slug):
        raise HTTPException(status_code=422, detail="ID предмета: 2–48 символов a-z, 0-9, _ или -")
    if db.get(CosmeticItem, slug):
        raise HTTPException(status_code=409, detail="Предмет с таким ID уже существует")
    values = validate_admin_item(body)
    item = CosmeticItem(
        slug=slug, title=values["title"], description=values["description"],
        kind=values["kind"], price=values["price"], rarity=values["rarity"],
        style_key=values["style"], nitro_only=values["nitro_only"], active=values["active"],
    )
    db.add(item)
    db.commit()
    return {"ok": True, "item": admin_item_payload(item)}


@app.put("/api/admin/items/{item_slug}")
def admin_update_item(item_slug: str, body: dict,
                      db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_discored_admin(user)
    item = db.get(CosmeticItem, item_slug)
    if not item:
        raise HTTPException(status_code=404, detail="Предмет не найден")
    values = validate_admin_item(body, item)
    item.title = values["title"]
    item.description = values["description"]
    item.kind = values["kind"]
    item.price = values["price"]
    item.rarity = values["rarity"]
    item.style_key = values["style"]
    item.nitro_only = values["nitro_only"]
    item.active = values["active"]
    db.commit()
    return {"ok": True, "item": admin_item_payload(item)}


@app.delete("/api/admin/items/{item_slug}")
def admin_disable_item(item_slug: str, db: Session = Depends(get_db),
                       user: User = Depends(current_user)):
    require_discored_admin(user)
    item = db.get(CosmeticItem, item_slug)
    if not item:
        raise HTTPException(status_code=404, detail="Предмет не найден")
    item.active = False
    db.commit()
    return {"ok": True, "item": admin_item_payload(item)}


@app.post("/api/admin/users/{target_user_id}/orbs")
def admin_change_orbs(target_user_id: int, body: dict,
                      db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_discored_admin(user)
    target = db.get(User, target_user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    try:
        amount = int(body.get("amount"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="Укажи целое число орбсов")
    if amount == 0 or abs(amount) > 1_000_000:
        raise HTTPException(status_code=422, detail="Изменение должно быть от 1 до 1 000 000 орбсов")
    reason = str(body.get("reason") or "Изменение администратором").strip()[:100]
    wallet = ensure_user_wallet(db, target.id)
    if wallet.balance + amount < 0:
        raise HTTPException(status_code=400, detail="Нельзя списать больше орбсов, чем есть на балансе")
    wallet.balance += amount
    wallet_transaction(db, target.id, amount, wallet.balance, "admin", f"Администратор: {reason}")
    db.commit()
    return {"ok": True, "user": admin_user_payload(db, target)}


@app.post("/api/admin/users/{target_user_id}/nitro")
def admin_set_nitro(target_user_id: int, body: dict,
                    db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_discored_admin(user)
    target = db.get(User, target_user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    plan = str(body.get("plan") or "").strip().lower()
    existing = db.get(NitroSubscription, target.id)
    if plan in ("none", "remove", "off"):
        if existing:
            db.delete(existing)
        db.query(ServerBoost).filter(ServerBoost.user_id == target.id, ServerBoost.source == "nitro").delete(synchronize_session=False)
        db.commit()
        return {"ok": True, "user": admin_user_payload(db, target)}
    if plan not in ("basic", "plus"):
        raise HTTPException(status_code=422, detail="План должен быть basic, plus или none")
    try:
        days = int(body.get("days", 30))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="Длительность должна быть числом дней")
    if not 1 <= days <= 365:
        raise HTTPException(status_code=422, detail="Длительность должна быть от 1 до 365 дней")
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=days)
    if existing:
        existing.plan = plan
        existing.expires_at = expires
        existing.purchased_at = now
    else:
        db.add(NitroSubscription(user_id=target.id, plan=plan, expires_at=expires, purchased_at=now))
    if plan != "plus":
        db.query(ServerBoost).filter(ServerBoost.user_id == target.id, ServerBoost.source == "nitro").delete(synchronize_session=False)
    else:
        for boost in db.scalars(select(ServerBoost).where(ServerBoost.user_id == target.id, ServerBoost.source == "nitro")).all():
            boost.expires_at = expires
    db.commit()
    return {"ok": True, "user": admin_user_payload(db, target)}


def server_boost_payload(db: Session, community_id: int, user_id: int) -> dict:
    now = datetime.now(timezone.utc)
    rows = db.scalars(select(ServerBoost).where(ServerBoost.community_id == community_id)).all()
    active = []
    for row in rows:
        expiry = row.expires_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry > now:
            active.append(row)
    count = len(active)
    level = 3 if count >= 14 else 2 if count >= 7 else 1 if count >= 2 else 0
    mine = next((row for row in active if row.user_id == user_id), None)
    nitro = active_nitro(db, user_id)
    used_nitro_slots = db.scalars(select(ServerBoost).where(ServerBoost.user_id == user_id, ServerBoost.source == "nitro")).all()
    used_nitro_slots = [row for row in used_nitro_slots if (row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at) > now]
    return {
        "server_id": community_id, "boost_count": count, "level": level,
        "next_level_at": 2 if count < 2 else 7 if count < 7 else 14 if count < 14 else None,
        "my_boost": {"source": mine.source, "expires_at": mine.expires_at.isoformat()} if mine else None,
        "nitro_active": bool(nitro), "nitro_plan": nitro.plan if nitro else None,
        "nitro_boosts_used": len(used_nitro_slots),
        "nitro_boost_slots": 2 if nitro and nitro.plan == "plus" else 0,
    }


@app.get("/api/servers/{community_id}/boosts")
def get_server_boosts(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not db.get(Community, community_id):
        raise HTTPException(status_code=404, detail="Сервер не найден")
    if not db.scalar(select(Membership.id).where(Membership.community_id == community_id, Membership.user_id == user.id)):
        raise HTTPException(status_code=403, detail="Сначала вступи на сервер")
    payload = server_boost_payload(db, community_id, user.id)
    db.commit()
    return payload


@app.post("/api/servers/{community_id}/boosts")
def boost_server(community_id: int, body: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not db.get(Community, community_id):
        raise HTTPException(status_code=404, detail="Сервер не найден")
    if not db.scalar(select(Membership.id).where(Membership.community_id == community_id, Membership.user_id == user.id)):
        raise HTTPException(status_code=403, detail="Сначала вступи на сервер")
    existing = db.scalar(select(ServerBoost).where(ServerBoost.community_id == community_id, ServerBoost.user_id == user.id))
    now = datetime.now(timezone.utc)
    if existing:
        old_expiry = existing.expires_at.replace(tzinfo=timezone.utc) if existing.expires_at.tzinfo is None else existing.expires_at
        if old_expiry > now:
            raise HTTPException(status_code=409, detail="Ты уже поддерживаешь этот сервер")
        db.delete(existing)
        db.flush()
    source = str(body.get("source") or "orbs").lower()
    if source == "nitro":
        subscription = active_nitro(db, user.id)
        if not subscription or subscription.plan != "plus":
            raise HTTPException(status_code=403, detail="Два бонусных буста доступны с Nitro")
        used = db.scalars(select(ServerBoost).where(ServerBoost.user_id == user.id, ServerBoost.source == "nitro")).all()
        used = [row for row in used if (row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at) > now]
        if len(used) >= 2:
            raise HTTPException(status_code=400, detail="Оба Nitro-буста уже используются")
        expires = subscription.expires_at
    elif source == "orbs":
        wallet = ensure_user_wallet(db, user.id)
        price = 900
        if wallet.balance < price:
            raise HTTPException(status_code=400, detail="Для буста нужно 900 орбсов")
        wallet.balance -= price
        wallet_transaction(db, user.id, -price, wallet.balance, "boost", f"Буст сервера #{community_id} на 30 дней")
        expires = now + timedelta(days=30)
    else:
        raise HTTPException(status_code=422, detail="Неизвестный способ буста")
    db.add(ServerBoost(community_id=community_id, user_id=user.id, source=source, expires_at=expires))
    db.commit()
    return server_boost_payload(db, community_id, user.id)


@app.delete("/api/servers/{community_id}/boosts/me")
def unboost_server(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    boost = db.scalar(select(ServerBoost).where(ServerBoost.community_id == community_id, ServerBoost.user_id == user.id))
    if not boost:
        raise HTTPException(status_code=404, detail="Ты не бустишь этот сервер")
    db.delete(boost)
    db.commit()
    return server_boost_payload(db, community_id, user.id)


@app.get("/health")
def health():
    return {"ok": True, "service": "Discored API", "version": "0.2.0"}


@app.post("/api/auth/register")
def register(body: RegisterBody, db: Session = Depends(get_db)):
    username = body.username.strip().lower()
    email = body.email.strip().lower()
    if username.startswith(".") or username.endswith(".") or ".." in username:
        raise HTTPException(status_code=422, detail="Имя пользователя не может начинаться/заканчиваться точкой или содержать две точки подряд")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}", email):
        raise HTTPException(status_code=422, detail="Укажи корректный адрес электронной почты")
    if db.scalar(select(User.id).where(User.username == username)):
        raise HTTPException(status_code=409, detail="Это имя пользователя уже занято")
    if db.scalar(select(UserAccountSettings.user_id).where(UserAccountSettings.email == email)):
        raise HTTPException(status_code=409, detail="Этот адрес электронной почты уже используется")
    user = User(username=username, display_name=body.display_name.strip(), password_hash=hash_password(body.password))
    db.add(user)
    try:
        db.flush()
        db.add(UserAccountSettings(user_id=user.id, email=email, email_verified=False))
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Имя пользователя или электронная почта уже заняты")
    return {"access_token": make_token(user.id), "token_type": "bearer", "user": user_payload(user, db)}


@app.post("/api/auth/login")
def login(body: LoginBody, db: Session = Depends(get_db)):
    login_value = body.login.strip().lower()
    user = db.scalar(select(User).where(User.username == login_value))
    if user is None and "@" in login_value:
        account = db.scalar(select(UserAccountSettings).where(UserAccountSettings.email == login_value))
        user = db.get(User, account.user_id) if account else None
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Неверный логин/email или пароль")
    return {"access_token": make_token(user.id), "token_type": "bearer", "user": user_payload(user, db)}


@app.get("/api/me")
def me(db: Session = Depends(get_db), user: User = Depends(current_user)):
    payload = user_payload(user, db)
    payload["cosmetics"] = user_cosmetics_payload(db, user.id)
    payload["orbs"] = ensure_user_wallet(db, user.id).balance
    subscription = active_nitro(db, user.id)
    payload["nitro"] = {"active": bool(subscription), "plan": subscription.plan if subscription else None, "expires_at": subscription.expires_at.isoformat() if subscription else None}
    db.commit()
    return payload


@app.get("/api/me/account")
def get_my_account(db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = get_user_account_settings(db, user.id)
    db.commit()
    return {
        "username": user.username,
        "email": settings.email,
        "email_verified": settings.email_verified,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


@app.put("/api/me/account")
def update_my_account(body: AccountUpdateBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Текущий пароль указан неверно")
    username = body.username.strip().lower()
    email = body.email.strip().lower()
    if username.startswith(".") or username.endswith(".") or ".." in username:
        raise HTTPException(status_code=422, detail="Имя пользователя не может начинаться/заканчиваться точкой или содержать две точки подряд")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}", email):
        raise HTTPException(status_code=422, detail="Укажи корректный адрес электронной почты")
    duplicate_username = db.scalar(select(User.id).where(User.username == username, User.id != user.id))
    duplicate_email = db.scalar(select(UserAccountSettings.user_id).where(
        UserAccountSettings.email == email, UserAccountSettings.user_id != user.id
    ))
    if duplicate_username:
        raise HTTPException(status_code=409, detail="Это имя пользователя уже занято")
    if duplicate_email:
        raise HTTPException(status_code=409, detail="Этот адрес электронной почты уже используется")
    settings = get_user_account_settings(db, user.id)
    changed_email = settings.email != email
    user.username = username
    settings.email = email
    if changed_email:
        settings.email_verified = False
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Имя пользователя или электронная почта уже заняты")
    db.refresh(user)
    return {
        "user": user_payload(user, db),
        "account": {
            "username": user.username, "email": settings.email,
            "email_verified": settings.email_verified,
            "created_at": user.created_at.isoformat() if user.created_at else None,
        },
    }


@app.get("/api/me/privacy")
def get_my_privacy(db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = get_user_account_settings(db, user.id)
    db.commit()
    return {
        "dm_privacy": settings.dm_privacy,
        "profile_visibility": settings.profile_visibility,
        "allow_friend_requests": settings.allow_friend_requests,
        "share_activity": settings.share_activity,
    }


@app.put("/api/me/privacy")
def update_my_privacy(body: PrivacySettingsBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = get_user_account_settings(db, user.id)
    settings.dm_privacy = body.dm_privacy
    settings.profile_visibility = body.profile_visibility
    settings.allow_friend_requests = body.allow_friend_requests
    settings.share_activity = body.share_activity
    db.commit()
    return {
        "dm_privacy": settings.dm_privacy,
        "profile_visibility": settings.profile_visibility,
        "allow_friend_requests": settings.allow_friend_requests,
        "share_activity": settings.share_activity,
    }


@app.get("/api/me/banner")
def get_my_banner(db: Session = Depends(get_db), user: User = Depends(current_user)):
    media = db.get(ProfileMedia, user.id)
    if not media or not media.banner_attachment_id:
        return {"url": None}
    return {"url": f"/api/attachments/{media.banner_attachment_id}"}


@app.post("/api/me/avatar")
async def upload_my_avatar(file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    data, content_type = await read_verified_upload(file, image_only=True, max_bytes=user_upload_limit(db, user.id))
    if content_type == "image/gif" and not active_nitro(db, user.id):
        raise HTTPException(status_code=403, detail="Анимированный GIF-аватар доступен с Nitro")
    old_url = user.avatar_url or ""
    item = Attachment(owner_id=user.id, purpose="profile_avatar", filename=safe_filename(file.filename), content_type=content_type, size=len(data), data=data)
    db.add(item)
    db.flush()
    user.avatar_url = f"/api/attachments/{item.id}"
    if old_url.startswith("/api/attachments/"):
        try:
            old_id = int(old_url.rsplit("/", 1)[-1])
            old_item = db.get(Attachment, old_id)
            if old_item and old_item.owner_id == user.id and old_item.purpose == "profile_avatar":
                db.delete(old_item)
        except ValueError:
            pass
    db.commit()
    db.refresh(user)
    return user_payload(user, db)


@app.delete("/api/me/avatar")
def delete_my_avatar(db: Session = Depends(get_db), user: User = Depends(current_user)):
    old_url = user.avatar_url or ""
    user.avatar_url = None
    if old_url.startswith("/api/attachments/"):
        try:
            old_id = int(old_url.rsplit("/", 1)[-1])
            old_item = db.get(Attachment, old_id)
            if old_item and old_item.owner_id == user.id and old_item.purpose == "profile_avatar":
                db.delete(old_item)
        except ValueError:
            pass
    db.commit()
    db.refresh(user)
    return user_payload(user, db)


@app.post("/api/me/banner")
async def upload_my_banner(file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    data, content_type = await read_verified_upload(file, image_only=True)
    item = Attachment(owner_id=user.id, purpose="profile_banner", filename=safe_filename(file.filename), content_type=content_type, size=len(data), data=data)
    db.add(item)
    db.flush()
    media = db.get(ProfileMedia, user.id)
    if media is None:
        media = ProfileMedia(user_id=user.id, banner_attachment_id=item.id)
        db.add(media)
    else:
        old_item = db.get(Attachment, media.banner_attachment_id) if media.banner_attachment_id else None
        media.banner_attachment_id = item.id
        if old_item and old_item.owner_id == user.id and old_item.purpose == "profile_banner":
            db.delete(old_item)
    db.commit()
    return {"url": f"/api/attachments/{item.id}"}


@app.delete("/api/me/banner")
def delete_my_banner(db: Session = Depends(get_db), user: User = Depends(current_user)):
    media = db.get(ProfileMedia, user.id)
    if media and media.banner_attachment_id:
        old_item = db.get(Attachment, media.banner_attachment_id)
        media.banner_attachment_id = None
        db.flush()
        if old_item and old_item.owner_id == user.id and old_item.purpose == "profile_banner":
            db.delete(old_item)
        db.commit()
    return {"ok": True, "url": None}


@app.put("/api/me/password")
def change_my_password(body: ChangePasswordBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Текущий пароль указан неверно")
    if body.current_password == body.new_password:
        raise HTTPException(status_code=400, detail="Новый пароль должен отличаться от текущего")
    user.password_hash = hash_password(body.new_password)
    db.commit()
    return {"ok": True}


@app.get("/api/me/settings")
def get_my_settings(db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = db.get(UserSettings, user.id)
    if settings is None:
        settings = UserSettings(user_id=user.id)
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return {"theme": settings.theme, "compact_mode": settings.compact_mode, "reduce_motion": settings.reduce_motion}


@app.put("/api/me/settings")
def update_my_settings(body: UserSettingsBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    settings = db.get(UserSettings, user.id)
    if settings is None:
        settings = UserSettings(user_id=user.id)
        db.add(settings)
    settings.theme = body.theme
    settings.compact_mode = body.compact_mode
    settings.reduce_motion = body.reduce_motion
    db.commit()
    return {"theme": settings.theme, "compact_mode": settings.compact_mode, "reduce_motion": settings.reduce_motion}


@app.put("/api/me")
def update_me(body: ProfileBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    user.display_name = body.display_name.strip()
    user.bio = body.bio.strip()
    user.status = body.status.strip() or "В сети"
    user.avatar_url = body.avatar_url.strip() if body.avatar_url else None
    db.commit()
    db.refresh(user)
    return user_payload(user, db)


@app.get("/api/search/messages")
def search_messages(
    q: str = Query(default="", min_length=0, max_length=80),
    community_id: Optional[int] = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    query = q.strip()
    if len(query) < 2:
        return []
    statement = (
        select(Message, User, Channel, Community)
        .join(User, User.id == Message.author_id)
        .join(Channel, Channel.id == Message.channel_id)
        .join(Community, Community.id == Channel.community_id)
        .join(Membership, Membership.community_id == Community.id)
        .where(
            Membership.user_id == user.id,
            Message.content.ilike("%" + query + "%"),
        )
    )
    if community_id is not None:
        membership_for(db, community_id, user.id)
        statement = statement.where(Community.id == community_id)
    rows = db.execute(statement.order_by(desc(Message.created_at)).limit(120)).all()
    rows = [(message, author, channel, community) for message, author, channel, community in rows
            if channel_permission_allowed(db, channel, membership_for(db, community.id, user.id), user.id, "view_channel")
            and channel_permission_allowed(db, channel, membership_for(db, community.id, user.id), user.id, "read_history")][:40]
    return [{
        "id": message.id,
        "content": message.content,
        "created_at": message.created_at.isoformat(),
        "author": user_payload(author, db),
        "server_id": community.id,
        "server_name": community.name,
        "channel_id": channel.id,
        "channel_name": channel.name,
    } for message, author, channel, community in rows]


@app.get("/api/users")
def find_users(q: str = Query(default="", max_length=40), db: Session = Depends(get_db), user: User = Depends(current_user)):
    query = q.strip()
    if len(query) < 2:
        return []
    rows = db.scalars(select(User).where(
        User.id != user.id,
        or_(User.username.ilike("%" + query + "%"), User.display_name.ilike("%" + query + "%"))
    ).limit(20)).all()
    return [user_payload(item, db) for item in rows]


@app.get("/api/users/{target_user_id}/profile")
def public_user_profile(target_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    target = db.get(User, target_user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    preferences = get_user_account_settings(db, target.id)
    is_friend = are_users_friends(db, user.id, target.id)
    is_shared = share_server(db, user.id, target.id)
    can_see_full_profile = (
        user.id == target.id
        or is_friend
        or (preferences.profile_visibility == "friends_servers" and is_shared)
    )
    payload = user_payload(target, db)
    payload["cosmetics"] = user_cosmetics_payload(db, target.id)
    subscription = active_nitro(db, target.id)
    payload["nitro"] = {"active": bool(subscription), "plan": subscription.plan if subscription else None}
    payload["profile_private"] = not can_see_full_profile
    if not can_see_full_profile:
        payload["bio"] = ""
        payload["status"] = ""
    if not preferences.share_activity:
        payload["status"] = ""
    media = db.get(ProfileMedia, target.id)
    payload["banner_url"] = f"/api/attachments/{media.banner_attachment_id}" if media and media.banner_attachment_id and can_see_full_profile else None
    db.commit()
    return payload


@app.delete("/api/servers/{community_id}/leave")
def leave_server(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if membership.role == "owner":
        raise HTTPException(status_code=400, detail="Владелец не может покинуть сервер. Передай владение или удали сервер.")
    db.query(MembershipCommunityRole).filter(
        MembershipCommunityRole.community_id == community_id,
        MembershipCommunityRole.user_id == user.id,
    ).delete(synchronize_session=False)
    db.delete(membership)
    db.commit()
    return {"ok": True}


@app.delete("/api/servers/{community_id}")
def delete_server(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    community = db.get(Community, community_id)
    if not community:
        raise HTTPException(status_code=404, detail="Сервер не найден")
    membership = membership_for(db, community_id, user.id)
    if membership.role != "owner" or community.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Удалить сервер может только его владелец")

    channel_ids = db.scalars(select(Channel.id).where(Channel.community_id == community_id)).all()
    message_ids = db.scalars(select(Message.id).where(Message.channel_id.in_(channel_ids))).all() if channel_ids else []
    poll_ids = db.scalars(select(Poll.id).where(Poll.channel_id.in_(channel_ids))).all() if channel_ids else []
    thread_ids = db.scalars(select(MessageThread.id).where(MessageThread.channel_id.in_(channel_ids))).all() if channel_ids else []
    event_ids = db.scalars(select(ScheduledEvent.id).where(ScheduledEvent.community_id == community_id)).all()

    if poll_ids:
        db.query(PollVote).filter(PollVote.poll_id.in_(poll_ids)).delete(synchronize_session=False)
        db.query(PollOption).filter(PollOption.poll_id.in_(poll_ids)).delete(synchronize_session=False)
        db.query(Poll).filter(Poll.id.in_(poll_ids)).delete(synchronize_session=False)
    if thread_ids:
        db.query(ThreadReply).filter(ThreadReply.thread_id.in_(thread_ids)).delete(synchronize_session=False)
        db.query(MessageThread).filter(MessageThread.id.in_(thread_ids)).delete(synchronize_session=False)
    if message_ids:
        db.query(MessageReaction).filter(MessageReaction.message_id.in_(message_ids)).delete(synchronize_session=False)
        db.query(MessagePin).filter(MessagePin.message_id.in_(message_ids)).delete(synchronize_session=False)
        db.query(SavedMessage).filter(SavedMessage.message_id.in_(message_ids)).delete(synchronize_session=False)
    if channel_ids:
        db.query(Attachment).filter(Attachment.channel_id.in_(channel_ids)).delete(synchronize_session=False)
        db.query(ChannelReadState).filter(ChannelReadState.channel_id.in_(channel_ids)).delete(synchronize_session=False)
        db.query(ChannelSettings).filter(ChannelSettings.channel_id.in_(channel_ids)).delete(synchronize_session=False)
        db.query(ChannelCategoryLink).filter(ChannelCategoryLink.channel_id.in_(channel_ids)).delete(synchronize_session=False)
        db.query(Message).filter(Message.channel_id.in_(channel_ids)).delete(synchronize_session=False)
        db.query(Channel).filter(Channel.id.in_(channel_ids)).delete(synchronize_session=False)
    db.query(ChannelCategory).filter(ChannelCategory.community_id == community_id).delete(synchronize_session=False)
    if event_ids:
        db.query(EventRSVP).filter(EventRSVP.event_id.in_(event_ids)).delete(synchronize_session=False)
        db.query(ScheduledEvent).filter(ScheduledEvent.id.in_(event_ids)).delete(synchronize_session=False)
    db.query(ChannelInvite).filter(ChannelInvite.channel_id.in_(channel_ids) if channel_ids else ChannelInvite.channel_id == -1).delete(synchronize_session=False)
    db.query(ChannelPermissionOverride).filter(ChannelPermissionOverride.channel_id.in_(channel_ids) if channel_ids else ChannelPermissionOverride.channel_id == -1).delete(synchronize_session=False)
    db.query(ChannelAccessSettings).filter(ChannelAccessSettings.channel_id.in_(channel_ids) if channel_ids else ChannelAccessSettings.channel_id == -1).delete(synchronize_session=False)
    db.query(ChannelMute).filter(ChannelMute.channel_id.in_(channel_ids) if channel_ids else ChannelMute.channel_id == -1).delete(synchronize_session=False)
    category_ids = db.scalars(select(ChannelCategory.id).where(ChannelCategory.community_id == community_id)).all()
    if category_ids:
        db.query(CategoryPermissionOverride).filter(CategoryPermissionOverride.category_id.in_(category_ids)).delete(synchronize_session=False)
    db.query(ServerModerationAction).filter(ServerModerationAction.community_id == community_id).delete(synchronize_session=False)
    db.query(ServerBan).filter(ServerBan.community_id == community_id).delete(synchronize_session=False)
    db.query(ServerNickname).filter(ServerNickname.community_id == community_id).delete(synchronize_session=False)
    db.query(Membership).filter(Membership.community_id == community_id).delete(synchronize_session=False)
    advanced_settings = db.get(CommunityAdvancedSettings, community_id)
    if advanced_settings:
        db.delete(advanced_settings)
    server_settings = db.get(CommunitySettings, community_id)
    if server_settings:
        server_image_ids = [value for value in (server_settings.icon_attachment_id, server_settings.banner_attachment_id) if value]
        if server_image_ids:
            db.query(Attachment).filter(Attachment.id.in_(server_image_ids)).delete(synchronize_session=False)
        db.delete(server_settings)
    db.delete(community)
    db.commit()
    return {"ok": True, "deleted_server_id": community_id}


@app.get("/api/servers")
def list_servers(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.execute(
        select(Community, Membership.role)
        .join(Membership, Membership.community_id == Community.id)
        .where(Membership.user_id == user.id)
        .order_by(Community.created_at)
    ).all()
    result = []
    for community, role in rows:
        settings = db.get(CommunitySettings, community.id)
        result.append({
            "id": community.id, "name": community.name, "description": community.description,
            "invite_code": community.invite_code, "role": role,
            "icon_url": f"/api/attachments/{settings.icon_attachment_id}" if settings and settings.icon_attachment_id else None,
        })
    return result


@app.post("/api/servers")
def create_server(body: CommunityBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    community = Community(
        name=body.name.strip(), description=body.description.strip(),
        owner_id=user.id, invite_code=secrets.token_urlsafe(8),
    )
    db.add(community)
    db.flush()
    db.add(Membership(community_id=community.id, user_id=user.id, role="owner"))
    settings = CommunitySettings(community_id=community.id)
    if body.template == "community":
        categories = [
            ChannelCategory(community_id=community.id, name="ИНФОРМАЦИЯ", position=0),
            ChannelCategory(community_id=community.id, name="ОБЩЕНИЕ", position=1),
            ChannelCategory(community_id=community.id, name="ГОЛОСОВЫЕ КАНАЛЫ", position=2),
        ]
    else:
        categories = [
            ChannelCategory(community_id=community.id, name="ТЕКСТОВЫЕ КАНАЛЫ", position=0),
            ChannelCategory(community_id=community.id, name="ГОЛОСОВЫЕ КАНАЛЫ", position=1),
        ]
    db.add(settings)
    db.add_all(categories)
    db.flush()
    if body.template == "community":
        channel_specs = [
            ("правила", "text", categories[0].id),
            ("объявления", "text", categories[0].id),
            ("общий", "text", categories[1].id),
            ("голосовой", "voice", categories[2].id),
        ]
    else:
        channel_specs = [
            ("общий", "text", categories[0].id),
            ("голосовой", "voice", categories[1].id),
        ]
    for channel_name, channel_type, category_id in channel_specs:
        channel = Channel(community_id=community.id, name=channel_name, channel_type=channel_type)
        db.add(channel)
        db.flush()
        db.add(ChannelCategoryLink(channel_id=channel.id, category_id=category_id))
    db.commit()
    db.refresh(community)
    return {
        "id": community.id, "name": community.name, "description": community.description,
        "invite_code": community.invite_code, "role": "owner",
    }


@app.get("/api/invites/{invite_code}/preview")
def preview_server_invite(invite_code: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    community = db.scalar(select(Community).where(Community.invite_code == invite_code))
    if not community:
        raise HTTPException(status_code=404, detail="Приглашение не найдено или устарело")
    values = load_server_advanced_settings(db, community.id)
    return {
        "server": {"id": community.id, "name": community.name, "description": community.description},
        "welcome_screen_enabled": bool(values["welcome_screen_enabled"]),
        "welcome_screen_title": values["welcome_screen_title"],
        "welcome_screen_description": values["welcome_screen_description"],
        "require_rules_acceptance": bool(values["require_rules_acceptance"]),
        "server_rules_text": values["server_rules_text"],
    }


@app.post("/api/servers/join/{invite_code}")
def join_server(invite_code: str, accept_rules: bool = Query(False), db: Session = Depends(get_db), user: User = Depends(current_user)):
    community = db.scalar(select(Community).where(Community.invite_code == invite_code))
    if not community:
        raise HTTPException(status_code=404, detail="Приглашение не найдено или устарело")
    ban = db.scalar(select(ServerBan).where(ServerBan.community_id == community.id, ServerBan.user_id == user.id))
    if ban:
        if ban.expires_at:
            expiry = ban.expires_at if ban.expires_at.tzinfo else ban.expires_at.replace(tzinfo=timezone.utc)
            if expiry <= datetime.now(timezone.utc):
                db.delete(ban)
                db.commit()
            else:
                raise HTTPException(status_code=403, detail="Ты временно заблокирован на этом сервере")
        else:
            raise HTTPException(status_code=403, detail="Ты заблокирован на этом сервере")
    advanced = load_server_advanced_settings(db, community.id)
    if advanced["require_rules_acceptance"] and not accept_rules:
        raise HTTPException(status_code=403, detail="Для вступления нужно принять правила сервера")
    existing = db.scalar(select(Membership).where(
        Membership.community_id == community.id, Membership.user_id == user.id
    ))
    if not existing:
        settings = db.get(CommunitySettings, community.id)
        level = settings.verification_level if settings else "none"
        minimum_age = {"none": 0, "low": 600, "medium": 3600, "high": 86400}.get(level, 0)
        created_at = user.created_at or datetime.now(timezone.utc)
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        account_age = (datetime.now(timezone.utc) - created_at).total_seconds()
        if account_age < minimum_age:
            raise HTTPException(status_code=403, detail="Для вступления на этот сервер аккаунт должен быть старше " + {
                "low": "10 минут", "medium": "1 часа", "high": "24 часов"
            }.get(level, "указанного срока"))
        db.add(Membership(community_id=community.id, user_id=user.id, role="member"))
        if advanced["welcome_enabled"]:
            welcome_text = str(advanced["welcome_message"]).replace("{user}", user.display_name).replace("{server}", community.name)
            notify_user(db, user.id, "welcome", "Добро пожаловать на сервер", welcome_text[:300], f"/?server={community.id}")
            welcome_channel_id = int(advanced.get("welcome_channel_id") or 0)
            welcome_channel = db.get(Channel, welcome_channel_id) if welcome_channel_id else None
            if welcome_channel and welcome_channel.community_id == community.id and welcome_channel.channel_type in ("text", "forum"):
                db.add(Message(
                    channel_id=welcome_channel.id,
                    author_id=community.owner_id,
                    content=welcome_text[:2000],
                ))
        db.commit()
    return {"ok": True, "server_id": community.id, "already_member": bool(existing)}


@app.get("/api/servers/{community_id}")
def server_details(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    community = db.get(Community, community_id)
    if not community:
        raise HTTPException(status_code=404, detail="Сервер не найден")
    membership = membership_for(db, community_id, user.id)
    all_channels = db.scalars(select(Channel).where(Channel.community_id == community_id)).all()
    all_categories = db.scalars(select(ChannelCategory).where(
        ChannelCategory.community_id == community_id
    ).order_by(ChannelCategory.position, ChannelCategory.id)).all()
    category_order = {item.id: index for index, item in enumerate(all_categories)}
    category_links = {row.channel_id: row for row in db.scalars(select(ChannelCategoryLink).where(
        ChannelCategoryLink.channel_id.in_([ch.id for ch in all_channels]) if all_channels else ChannelCategoryLink.channel_id == -1
    )).all()}
    channels = [ch for ch in all_channels if channel_permission_allowed(db, ch, membership, user.id, "view_channel")]
    channels.sort(key=lambda ch: (
        category_order.get(category_links[ch.id].category_id, len(category_order)) if ch.id in category_links else len(category_order),
        category_links[ch.id].position if ch.id in category_links else ch.id,
        ch.id,
    ))
    visible_category_ids = {category_links[ch.id].category_id for ch in channels if ch.id in category_links}
    categories = [item for item in all_categories if item.id in visible_category_ids or not any(link.category_id == item.id for link in category_links.values())]
    channel_settings = {item.channel_id: item for item in db.scalars(select(ChannelSettings).where(
        ChannelSettings.channel_id.in_([ch.id for ch in channels]) if channels else ChannelSettings.channel_id == -1
    )).all()}
    mute_rows = {item.channel_id: item for item in db.scalars(select(ChannelMute).where(
        ChannelMute.channel_id.in_([ch.id for ch in channels]), ChannelMute.user_id == user.id
    )).all()} if channels else {}
    settings = db.get(CommunitySettings, community_id)
    member_rows = db.execute(
        select(User, Membership.role).join(Membership, Membership.user_id == User.id)
        .where(Membership.community_id == community_id).order_by(Membership.joined_at)
    ).all()
    member_ids = [member.id for member, _ in member_rows]
    presence_rows = db.scalars(select(UserPresence).where(UserPresence.user_id.in_(member_ids))).all() if member_ids else []
    presence_by_user = {presence.user_id: presence for presence in presence_rows}
    presence_cutoff = int(datetime.now(timezone.utc).timestamp()) - 180
    custom_roles = db.scalars(select(CommunityRole).where(
        CommunityRole.community_id == community_id
    ).order_by(CommunityRole.position, CommunityRole.id)).all()
    custom_role_rows = db.execute(
        select(MembershipCommunityRole.user_id, CommunityRole.id, CommunityRole.name, CommunityRole.color)
        .join(CommunityRole, CommunityRole.id == MembershipCommunityRole.role_id)
        .where(MembershipCommunityRole.community_id == community_id)
    ).all()
    custom_roles_by_user: dict[int, list[dict]] = {}
    for member_id, role_id, role_name, role_color in custom_role_rows:
        custom_roles_by_user.setdefault(member_id, []).append({
            "id": role_id, "name": role_name, "color": role_color
        })
    return {
        "server": {
            "id": community.id, "name": community.name, "description": community.description,
            "invite_code": community.invite_code, "role": membership.role,
            "icon_url": f"/api/attachments/{settings.icon_attachment_id}" if settings and settings.icon_attachment_id else None,
            "banner_url": f"/api/attachments/{settings.banner_attachment_id}" if settings and settings.banner_attachment_id else None,
            "allow_member_invites": settings.allow_member_invites if settings else True,
        },
        "roles": [{
            "id": role.id, "name": role.name, "color": role.color,
            "position": role.position, "hoist": role.hoist, "mentionable": role.mentionable,
        } for role in custom_roles],
        "emojis": [{
            "id": item.id, "name": item.name, "url": f"/api/attachments/{item.attachment_id}",
        } for item in db.scalars(select(CommunityEmoji).where(CommunityEmoji.community_id == community_id).order_by(CommunityEmoji.name)).all()],
        "stickers": [{
            "id": item.id, "name": item.name, "description": item.description,
            "url": f"/api/attachments/{item.attachment_id}",
        } for item in db.scalars(select(CommunitySticker).where(CommunitySticker.community_id == community_id).order_by(CommunitySticker.name)).all()],
        "categories": [{"id": item.id, "name": item.name, "position": item.position} for item in categories],
        "channels": [{
            "id": ch.id, "name": ch.name, "type": ch.channel_type,
            "category_id": category_links[ch.id].category_id if ch.id in category_links else None,
            "topic": channel_settings[ch.id].topic if ch.id in channel_settings else "",
            "slowmode_seconds": channel_settings[ch.id].slowmode_seconds if ch.id in channel_settings else 0,
            "announcement": channel_settings[ch.id].announcement if ch.id in channel_settings else False,
            "is_private": channel_is_private(db, ch.id),
            "muted": bool(mute_rows.get(ch.id) and mute_rows[ch.id].muted),
            "can_manage": can_manage_channel_settings(db, ch, membership, user.id),
        } for ch in channels],
        "members": [{
            "user": user_payload(member, db), "role": role,
            "roles": custom_roles_by_user.get(member.id, []),
            "nickname": (db.scalar(select(ServerNickname.nickname).where(
                ServerNickname.community_id == community_id, ServerNickname.user_id == member.id
            )) or member.display_name),
            "online": bool(presence_by_user.get(member.id) and presence_by_user[member.id].last_seen >= presence_cutoff and presence_by_user[member.id].presence_status != "invisible"),
            "presence_status": (presence_by_user[member.id].presence_status if presence_by_user.get(member.id) and presence_by_user[member.id].last_seen >= presence_cutoff else "offline"),
        } for member, role in member_rows],
    }


@app.get("/api/servers/{community_id}/settings")
def get_server_settings(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership_for(db, community_id, user.id)
    community = db.get(Community, community_id)
    settings = db.get(CommunitySettings, community_id)
    if settings is None:
        settings = CommunitySettings(community_id=community_id)
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return {
        "id": community.id,
        "name": community.name,
        "description": community.description,
        "invite_code": community.invite_code,
        "role": membership_for(db, community_id, user.id).role,
        "icon_url": f"/api/attachments/{settings.icon_attachment_id}" if settings.icon_attachment_id else None,
        "banner_url": f"/api/attachments/{settings.banner_attachment_id}" if settings.banner_attachment_id else None,
        "verification_level": settings.verification_level,
        "default_notifications": settings.default_notifications,
        "allow_member_invites": settings.allow_member_invites,
        "system_channel_id": settings.system_channel_id,
    }


@app.get("/api/servers/{community_id}/advanced-settings")
def get_server_advanced_settings(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership_for(db, community_id, user.id)
    return {"settings": load_server_advanced_settings(db, community_id), "count": len(SERVER_ADVANCED_DEFAULTS)}


@app.patch("/api/servers/{community_id}/advanced-settings")
def update_server_advanced_settings(community_id: int, body: ServerAdvancedSettingsBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Расширенные настройки доступны владельцу и администраторам")
    clean = validate_server_advanced_settings(body.settings, db, community_id)
    values = load_server_advanced_settings(db, community_id)
    values.update(clean)
    row = db.get(CommunityAdvancedSettings, community_id)
    if row is None:
        row = CommunityAdvancedSettings(community_id=community_id, payload=json.dumps(values, ensure_ascii=False))
        db.add(row)
    else:
        row.payload = json.dumps(values, ensure_ascii=False)
        row.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"ok": True, "settings": values, "updated": len(clean)}


@app.patch("/api/servers/{community_id}/settings")
def update_server_settings(community_id: int, body: ServerSettingsBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Изменять настройки сервера могут владелец и администраторы")
    community = db.get(Community, community_id)
    settings = db.get(CommunitySettings, community_id)
    if settings is None:
        settings = CommunitySettings(community_id=community_id)
        db.add(settings)
    community.name = body.name.strip()
    community.description = body.description.strip()
    settings.verification_level = body.verification_level
    settings.default_notifications = body.default_notifications
    settings.allow_member_invites = body.allow_member_invites
    db.commit()
    return {"ok": True}


async def upload_server_image(community_id: int, file: UploadFile, purpose: str, db: Session, user: User):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Только владелец и администраторы могут менять оформление сервера")
    community = db.get(Community, community_id)
    if not community:
        raise HTTPException(status_code=404, detail="Сервер не найден")
    data, content_type = await read_verified_upload(file, image_only=True)
    item = Attachment(
        owner_id=user.id, purpose=purpose, filename=safe_filename(file.filename),
        content_type=content_type, size=len(data), data=data,
    )
    db.add(item)
    db.flush()
    settings = db.get(CommunitySettings, community_id)
    if settings is None:
        settings = CommunitySettings(community_id=community_id)
        db.add(settings)
    attr = "icon_attachment_id" if purpose == "server_icon" else "banner_attachment_id"
    old_id = getattr(settings, attr)
    setattr(settings, attr, item.id)
    if old_id:
        old_item = db.get(Attachment, old_id)
        if old_item and old_item.purpose == purpose:
            db.delete(old_item)
    db.commit()
    return {"url": f"/api/attachments/{item.id}"}


def delete_server_image(community_id: int, purpose: str, db: Session, user: User):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Менять оформление сервера могут владелец и администраторы")
    settings = db.get(CommunitySettings, community_id)
    if not settings:
        return {"ok": True}
    attr = "icon_attachment_id" if purpose == "server_icon" else "banner_attachment_id"
    attachment_id = getattr(settings, attr)
    setattr(settings, attr, None)
    if attachment_id:
        item = db.get(Attachment, attachment_id)
        if item and item.purpose == purpose:
            db.delete(item)
    db.commit()
    return {"ok": True}


@app.delete("/api/servers/{community_id}/icon")
def delete_server_icon(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return delete_server_image(community_id, "server_icon", db, user)


@app.delete("/api/servers/{community_id}/banner")
def delete_server_banner(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return delete_server_image(community_id, "server_banner", db, user)


@app.post("/api/servers/{community_id}/icon")
async def upload_server_icon(community_id: int, file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    return await upload_server_image(community_id, file, "server_icon", db, user)


@app.post("/api/servers/{community_id}/banner")
async def upload_server_banner(community_id: int, file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    return await upload_server_image(community_id, file, "server_banner", db, user)


@app.post("/api/servers/{community_id}/channels")
def create_channel(community_id: int, body: ChannelBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Создавать каналы могут владелец и администраторы")
    channel = Channel(community_id=community_id, name=clean_channel_name(body.name), channel_type=body.channel_type)
    db.add(channel)
    db.flush()
    if body.channel_type in ("text", "forum"):
        default_slowmode = load_server_advanced_settings(db, community_id)["default_slowmode_seconds"]
        if default_slowmode:
            db.add(ChannelSettings(channel_id=channel.id, slowmode_seconds=default_slowmode))
    if hasattr(body, "category_id") and body.category_id:
        category = db.get(ChannelCategory, body.category_id)
        if not category or category.community_id != community_id:
            raise HTTPException(status_code=400, detail="Категория не найдена")
        db.add(ChannelCategoryLink(channel_id=channel.id, category_id=category.id))
    db.commit()
    db.refresh(channel)
    return {"id": channel.id, "name": channel.name, "type": channel.channel_type}


@app.post("/api/servers/{community_id}/categories")
def create_category(community_id: int, body: CategoryBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Создавать категории могут владелец и администраторы")
    count = len(db.scalars(select(ChannelCategory.id).where(ChannelCategory.community_id == community_id)).all())
    category = ChannelCategory(community_id=community_id, name=body.name.strip().upper()[:80], position=count)
    db.add(category)
    db.commit()
    db.refresh(category)
    return {"id": category.id, "name": category.name, "position": category.position}


@app.patch("/api/servers/{community_id}/categories/{category_id}")
def rename_category(community_id: int, category_id: int, body: CategoryBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Изменять категории могут владелец и администраторы")
    category = db.scalar(select(ChannelCategory).where(
        ChannelCategory.id == category_id, ChannelCategory.community_id == community_id
    ))
    if not category:
        raise HTTPException(status_code=404, detail="Категория не найдена")
    category.name = body.name.strip().upper()[:80]
    db.commit()
    return {"ok": True}


@app.delete("/api/servers/{community_id}/categories/{category_id}")
def delete_category(community_id: int, category_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Удалять категории могут владелец и администраторы")
    category = db.scalar(select(ChannelCategory).where(
        ChannelCategory.id == category_id, ChannelCategory.community_id == community_id
    ))
    if not category:
        raise HTTPException(status_code=404, detail="Категория не найдена")
    links = db.scalars(select(ChannelCategoryLink).where(ChannelCategoryLink.category_id == category_id)).all()
    for link in links:
        db.delete(link)
    db.query(CategoryPermissionOverride).filter(CategoryPermissionOverride.category_id == category_id).delete(synchronize_session=False)
    db.delete(category)
    db.commit()
    return {"ok": True}


@app.post("/api/channels/{channel_id}/clone")
def clone_channel(channel_id: int, body: ChannelCloneBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    source = db.get(Channel, channel_id)
    if not source:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_manager(db, source, user)
    clone = Channel(
        community_id=source.community_id, name=clean_channel_name(body.name),
        channel_type=source.channel_type,
    )
    db.add(clone)
    db.flush()
    link = db.get(ChannelCategoryLink, channel_id)
    if link:
        db.add(ChannelCategoryLink(channel_id=clone.id, category_id=link.category_id, position=link.position + 1))
        siblings = db.scalars(select(ChannelCategoryLink).where(
            ChannelCategoryLink.category_id == link.category_id,
            ChannelCategoryLink.channel_id != clone.id,
        ).order_by(ChannelCategoryLink.position, ChannelCategoryLink.channel_id)).all()
        for index, sibling in enumerate(siblings):
            if sibling.channel_id != channel_id and sibling.position >= link.position + 1:
                sibling.position = max(sibling.position, index + 2)
    settings = db.get(ChannelSettings, channel_id)
    if settings:
        db.add(ChannelSettings(
            channel_id=clone.id, topic=settings.topic,
            slowmode_seconds=settings.slowmode_seconds, announcement=settings.announcement,
        ))
    access = db.get(ChannelAccessSettings, channel_id)
    if access:
        db.add(ChannelAccessSettings(channel_id=clone.id, is_private=access.is_private))
    overrides = db.scalars(select(ChannelPermissionOverride).where(ChannelPermissionOverride.channel_id == channel_id)).all()
    for item in overrides:
        db.add(ChannelPermissionOverride(
            channel_id=clone.id, target_type=item.target_type, target_id=item.target_id,
            permission=item.permission, effect=item.effect,
        ))
    db.commit()
    db.refresh(clone)
    return {"id": clone.id, "name": clone.name, "type": clone.channel_type}


@app.patch("/api/channels/{channel_id}")
def update_channel(channel_id: int, body: ChannelUpdateBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership = require_channel_manager(db, channel, user)
    channel.name = clean_channel_name(body.name)
    link = db.get(ChannelCategoryLink, channel_id)
    if body.category_id is None:
        if link:
            db.delete(link)
    else:
        category = db.get(ChannelCategory, body.category_id)
        if not category or category.community_id != channel.community_id:
            raise HTTPException(status_code=400, detail="Категория не найдена")
        if link:
            link.category_id = category.id
        else:
            db.add(ChannelCategoryLink(channel_id=channel_id, category_id=category.id))
    db.commit()
    return {"ok": True}


@app.delete("/api/channels/{channel_id}")
def delete_channel(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_manager(db, channel, user)
    message_ids = db.scalars(select(Message.id).where(Message.channel_id == channel_id)).all()
    poll_ids = db.scalars(select(Poll.id).where(Poll.channel_id == channel_id)).all()
    thread_ids = db.scalars(select(MessageThread.id).where(MessageThread.channel_id == channel_id)).all()
    if poll_ids:
        db.query(PollVote).filter(PollVote.poll_id.in_(poll_ids)).delete(synchronize_session=False)
        db.query(PollOption).filter(PollOption.poll_id.in_(poll_ids)).delete(synchronize_session=False)
        db.query(Poll).filter(Poll.id.in_(poll_ids)).delete(synchronize_session=False)
    if thread_ids:
        db.query(ThreadReply).filter(ThreadReply.thread_id.in_(thread_ids)).delete(synchronize_session=False)
        db.query(MessageThread).filter(MessageThread.id.in_(thread_ids)).delete(synchronize_session=False)
    if message_ids:
        db.query(MessageReaction).filter(MessageReaction.message_id.in_(message_ids)).delete(synchronize_session=False)
        db.query(MessagePin).filter(MessagePin.message_id.in_(message_ids)).delete(synchronize_session=False)
        db.query(SavedMessage).filter(SavedMessage.message_id.in_(message_ids)).delete(synchronize_session=False)
    db.query(ChannelInvite).filter(ChannelInvite.channel_id == channel_id).delete(synchronize_session=False)
    db.query(ChannelPermissionOverride).filter(ChannelPermissionOverride.channel_id == channel_id).delete(synchronize_session=False)
    db.query(ChannelAccessSettings).filter(ChannelAccessSettings.channel_id == channel_id).delete(synchronize_session=False)
    db.query(ChannelMute).filter(ChannelMute.channel_id == channel_id).delete(synchronize_session=False)
    db.query(ChannelReadState).filter(ChannelReadState.channel_id == channel_id).delete(synchronize_session=False)
    db.query(ChannelSettings).filter(ChannelSettings.channel_id == channel_id).delete(synchronize_session=False)
    db.query(ForumChannelConfig).filter(ForumChannelConfig.channel_id == channel_id).delete(synchronize_session=False)
    forum_tag_ids = db.scalars(select(ForumTag.id).where(ForumTag.channel_id == channel_id)).all()
    if forum_tag_ids:
        db.query(MessageForumTag).filter(MessageForumTag.tag_id.in_(forum_tag_ids)).delete(synchronize_session=False)
    db.query(ForumTag).filter(ForumTag.channel_id == channel_id).delete(synchronize_session=False)
    db.query(AnnouncementFollow).filter(or_(
        AnnouncementFollow.source_channel_id == channel_id,
        AnnouncementFollow.follower_channel_id == channel_id,
    )).delete(synchronize_session=False)
    db.query(ChannelCategoryLink).filter(ChannelCategoryLink.channel_id == channel_id).delete(synchronize_session=False)
    db.query(Attachment).filter(Attachment.channel_id == channel_id).delete(synchronize_session=False)
    db.query(Message).filter(Message.channel_id == channel_id).delete(synchronize_session=False)
    db.delete(channel)
    db.commit()
    return {"ok": True}


@app.post("/api/servers/{community_id}/invite")
def create_invite(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    settings = db.get(CommunitySettings, community_id)
    if not can_manage(membership) and not (settings and settings.allow_member_invites):
        raise HTTPException(status_code=403, detail="Создавать приглашения могут только администраторы")
    community = db.get(Community, community_id)
    return {"invite_code": community.invite_code}


@app.post("/api/servers/{community_id}/invite/rotate")
def rotate_invite(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Обновлять приглашения могут владелец и администраторы")
    community = db.get(Community, community_id)
    community.invite_code = secrets.token_urlsafe(8)
    db.commit()
    return {"invite_code": community.invite_code}


def community_role_payload(role: CommunityRole) -> dict:
    return {
        "id": role.id, "name": role.name, "color": role.color,
        "position": role.position, "hoist": role.hoist, "mentionable": role.mentionable,
    }


class CommunityAssetNameBody(BaseModel):
    name: str = Field(min_length=2, max_length=32, pattern=r"^[a-zA-Z0-9_]{2,32}$")


class CommunityStickerUpdateBody(BaseModel):
    name: str = Field(min_length=2, max_length=32, pattern=r"^[a-zA-Z0-9_]{2,32}$")
    description: str = Field(default="", max_length=100)


class WebhookCreateBody(BaseModel):
    channel_id: int = Field(gt=0)
    name: str = Field(min_length=2, max_length=80)


class WebhookExecuteBody(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


def community_emoji_payload(item: CommunityEmoji) -> dict:
    return {"id": item.id, "name": item.name, "url": f"/api/attachments/{item.attachment_id}"}


def community_sticker_payload(item: CommunitySticker) -> dict:
    return {
        "id": item.id, "name": item.name, "description": item.description,
        "url": f"/api/attachments/{item.attachment_id}",
    }


@app.get("/api/servers/{community_id}/emojis")
def list_community_emojis(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership_for(db, community_id, user.id)
    items = db.scalars(select(CommunityEmoji).where(
        CommunityEmoji.community_id == community_id
    ).order_by(CommunityEmoji.name)).all()
    return [community_emoji_payload(item) for item in items]


@app.post("/api/servers/{community_id}/emojis")
async def upload_community_emoji(community_id: int, name: str = Query(..., min_length=2, max_length=32, pattern=r"^[a-zA-Z0-9_]{2,32}$"), file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Загружать эмодзи могут владелец и администраторы")
    count = len(db.scalars(select(CommunityEmoji.id).where(CommunityEmoji.community_id == community_id)).all())
    if count >= 50:
        raise HTTPException(status_code=400, detail="На сервере уже загружено 50 эмодзи")
    if db.scalar(select(CommunityEmoji.id).where(CommunityEmoji.community_id == community_id, CommunityEmoji.name == name)):
        raise HTTPException(status_code=409, detail="Эмодзи с таким именем уже существует")
    data, content_type = await read_verified_upload(file, image_only=True)
    if len(data) > 256 * 1024:
        raise HTTPException(status_code=413, detail="Размер эмодзи не должен превышать 256 КБ")
    attachment = Attachment(
        owner_id=user.id, purpose="server_emoji", filename=safe_filename(file.filename),
        content_type=content_type, size=len(data), data=data,
    )
    db.add(attachment)
    db.flush()
    item = CommunityEmoji(
        community_id=community_id, name=name, attachment_id=attachment.id, created_by=user.id,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return community_emoji_payload(item)


@app.patch("/api/servers/{community_id}/emojis/{emoji_id}")
def rename_community_emoji(community_id: int, emoji_id: int, body: CommunityAssetNameBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Изменять эмодзи могут владелец и администраторы")
    item = db.get(CommunityEmoji, emoji_id)
    if not item or item.community_id != community_id:
        raise HTTPException(status_code=404, detail="Эмодзи не найдено")
    if db.scalar(select(CommunityEmoji.id).where(
        CommunityEmoji.community_id == community_id, CommunityEmoji.name == body.name, CommunityEmoji.id != emoji_id
    )):
        raise HTTPException(status_code=409, detail="Эмодзи с таким именем уже существует")
    item.name = body.name
    db.commit()
    return community_emoji_payload(item)


@app.delete("/api/servers/{community_id}/emojis/{emoji_id}")
def delete_community_emoji(community_id: int, emoji_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Удалять эмодзи могут владелец и администраторы")
    item = db.get(CommunityEmoji, emoji_id)
    if not item or item.community_id != community_id:
        raise HTTPException(status_code=404, detail="Эмодзи не найдено")
    attachment = db.get(Attachment, item.attachment_id)
    db.delete(item)
    db.commit()
    if attachment:
        db.delete(attachment)
        db.commit()
    return {"ok": True}


@app.get("/api/servers/{community_id}/stickers")
def list_community_stickers(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership_for(db, community_id, user.id)
    items = db.scalars(select(CommunitySticker).where(
        CommunitySticker.community_id == community_id
    ).order_by(CommunitySticker.name)).all()
    return [community_sticker_payload(item) for item in items]


@app.post("/api/servers/{community_id}/stickers")
async def upload_community_sticker(community_id: int, name: str = Query(..., min_length=2, max_length=32, pattern=r"^[a-zA-Z0-9_]{2,32}$"), description: str = Query("", max_length=100), file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Загружать стикеры могут владелец и администраторы")
    count = len(db.scalars(select(CommunitySticker.id).where(CommunitySticker.community_id == community_id)).all())
    if count >= 20:
        raise HTTPException(status_code=400, detail="На сервере уже загружено 20 стикеров")
    if db.scalar(select(CommunitySticker.id).where(CommunitySticker.community_id == community_id, CommunitySticker.name == name)):
        raise HTTPException(status_code=409, detail="Стикер с таким именем уже существует")
    data, content_type = await read_verified_upload(file, image_only=True)
    if len(data) > 512 * 1024:
        raise HTTPException(status_code=413, detail="Размер стикера не должен превышать 512 КБ")
    attachment = Attachment(
        owner_id=user.id, purpose="server_sticker", filename=safe_filename(file.filename),
        content_type=content_type, size=len(data), data=data,
    )
    db.add(attachment)
    db.flush()
    item = CommunitySticker(
        community_id=community_id, name=name, description=description,
        attachment_id=attachment.id, created_by=user.id,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return community_sticker_payload(item)


@app.patch("/api/servers/{community_id}/stickers/{sticker_id}")
def update_community_sticker(community_id: int, sticker_id: int, body: CommunityStickerUpdateBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Изменять стикеры могут владелец и администраторы")
    item = db.get(CommunitySticker, sticker_id)
    if not item or item.community_id != community_id:
        raise HTTPException(status_code=404, detail="Стикер не найден")
    duplicate = db.scalar(select(CommunitySticker.id).where(
        CommunitySticker.community_id == community_id, CommunitySticker.name == body.name, CommunitySticker.id != sticker_id
    ))
    if duplicate:
        raise HTTPException(status_code=409, detail="Стикер с таким именем уже существует")
    item.name = body.name
    item.description = body.description
    db.commit()
    return community_sticker_payload(item)


@app.delete("/api/servers/{community_id}/stickers/{sticker_id}")
def delete_community_sticker(community_id: int, sticker_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Удалять стикеры могут владелец и администраторы")
    item = db.get(CommunitySticker, sticker_id)
    if not item or item.community_id != community_id:
        raise HTTPException(status_code=404, detail="Стикер не найден")
    attachment = db.get(Attachment, item.attachment_id)
    db.delete(item)
    db.commit()
    if attachment:
        db.delete(attachment)
        db.commit()
    return {"ok": True}


@app.get("/api/servers/{community_id}/roles")
def list_community_roles(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership_for(db, community_id, user.id)
    roles = db.scalars(select(CommunityRole).where(
        CommunityRole.community_id == community_id
    ).order_by(CommunityRole.position, CommunityRole.id)).all()
    return [community_role_payload(role) for role in roles]


@app.post("/api/servers/{community_id}/roles")
def create_community_role(community_id: int, body: CommunityRoleBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Создавать роли могут владелец и администраторы")
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Укажи название роли")
    role_count = len(db.scalars(select(CommunityRole.id).where(CommunityRole.community_id == community_id)).all())
    if role_count >= 100:
        raise HTTPException(status_code=400, detail="На сервере уже создано максимальное количество ролей (100)")
    if db.scalar(select(CommunityRole.id).where(
        CommunityRole.community_id == community_id,
        CommunityRole.name == name,
    )):
        raise HTTPException(status_code=409, detail="Роль с таким названием уже существует")
    role = CommunityRole(
        community_id=community_id, name=name, color=body.color.lower(),
        position=role_count, hoist=body.hoist, mentionable=body.mentionable,
    )
    db.add(role)
    db.commit()
    db.refresh(role)
    return community_role_payload(role)


@app.patch("/api/servers/{community_id}/roles/{role_id}")
def update_community_role(community_id: int, role_id: int, body: CommunityRoleBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Изменять роли могут владелец и администраторы")
    role = db.get(CommunityRole, role_id)
    if not role or role.community_id != community_id:
        raise HTTPException(status_code=404, detail="Роль не найдена")
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Укажи название роли")
    duplicate = db.scalar(select(CommunityRole.id).where(
        CommunityRole.community_id == community_id,
        CommunityRole.name == name,
        CommunityRole.id != role_id,
    ))
    if duplicate:
        raise HTTPException(status_code=409, detail="Роль с таким названием уже существует")
    role.name = name
    role.color = body.color.lower()
    role.hoist = body.hoist
    role.mentionable = body.mentionable
    db.commit()
    return community_role_payload(role)


@app.delete("/api/servers/{community_id}/roles/{role_id}")
def delete_community_role(community_id: int, role_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Удалять роли могут владелец и администраторы")
    role = db.get(CommunityRole, role_id)
    if not role or role.community_id != community_id:
        raise HTTPException(status_code=404, detail="Роль не найдена")
    db.query(MembershipCommunityRole).filter(
        MembershipCommunityRole.community_id == community_id,
        MembershipCommunityRole.role_id == role_id,
    ).delete(synchronize_session=False)
    db.query(ChannelPermissionOverride).filter(
        ChannelPermissionOverride.target_type == "role",
        ChannelPermissionOverride.target_id == str(role_id),
    ).delete(synchronize_session=False)
    db.query(CategoryPermissionOverride).filter(
        CategoryPermissionOverride.target_type == "role",
        CategoryPermissionOverride.target_id == str(role_id),
    ).delete(synchronize_session=False)
    db.delete(role)
    db.commit()
    return {"ok": True}


@app.put("/api/servers/{community_id}/members/{target_user_id}/roles")
def set_member_community_roles(community_id: int, target_user_id: int, body: MemberCommunityRolesBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    actor = membership_for(db, community_id, user.id)
    if not can_manage(actor):
        raise HTTPException(status_code=403, detail="Назначать роли могут владелец и администраторы")
    if target_user_id == user.id and actor.role != "owner":
        raise HTTPException(status_code=403, detail="Администратор не может менять собственные роли")
    target = db.scalar(select(Membership).where(
        Membership.community_id == community_id, Membership.user_id == target_user_id
    ))
    if not target:
        raise HTTPException(status_code=404, detail="Участник не найден")
    if target.role == "owner":
        raise HTTPException(status_code=400, detail="Нельзя менять дополнительные роли владельца")
    role_ids = list(dict.fromkeys(body.role_ids))
    roles = db.scalars(select(CommunityRole).where(
        CommunityRole.community_id == community_id, CommunityRole.id.in_(role_ids)
    )).all() if role_ids else []
    if len(roles) != len(role_ids):
        raise HTTPException(status_code=400, detail="Одна из ролей не принадлежит этому серверу")
    db.query(MembershipCommunityRole).filter(
        MembershipCommunityRole.community_id == community_id,
        MembershipCommunityRole.user_id == target_user_id,
    ).delete(synchronize_session=False)
    for role in roles:
        db.add(MembershipCommunityRole(community_id=community_id, user_id=target_user_id, role_id=role.id))
    db.commit()
    return {"ok": True, "roles": [community_role_payload(role) for role in roles]}


@app.patch("/api/servers/{community_id}/members/{target_user_id}")
def change_member_role(community_id: int, target_user_id: int, role: str = Query(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    actor = membership_for(db, community_id, user.id)
    if actor.role != "owner":
        raise HTTPException(status_code=403, detail="Роли может менять только владелец сервера")
    if target_user_id == user.id:
        raise HTTPException(status_code=400, detail="Нельзя изменить собственную роль владельца")
    if role not in ("admin", "moderator", "member"):
        raise HTTPException(status_code=400, detail="Недопустимая роль")
    target = db.scalar(select(Membership).where(
        Membership.community_id == community_id, Membership.user_id == target_user_id
    ))
    if not target:
        raise HTTPException(status_code=404, detail="Участник не найден")
    if target.role == "owner":
        raise HTTPException(status_code=400, detail="Нельзя изменить роль владельца")
    target.role = role
    db.commit()
    return {"ok": True, "role": role}


@app.delete("/api/servers/{community_id}/members/{target_user_id}")
def kick_server_member(community_id: int, target_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    actor = membership_for(db, community_id, user.id)
    target = db.scalar(select(Membership).where(
        Membership.community_id == community_id, Membership.user_id == target_user_id
    ))
    if not target:
        raise HTTPException(status_code=404, detail="Участник не найден")
    power = {"member": 1, "moderator": 2, "admin": 3, "owner": 4}
    if actor.role not in ("owner", "admin", "moderator"):
        raise HTTPException(status_code=403, detail="Недостаточно прав")
    if target.role == "owner" or target_user_id == user.id or power.get(actor.role, 0) <= power.get(target.role, 0):
        raise HTTPException(status_code=403, detail="Нельзя исключить этого участника")
    db.query(MembershipCommunityRole).filter(
        MembershipCommunityRole.community_id == community_id,
        MembershipCommunityRole.user_id == target_user_id,
    ).delete(synchronize_session=False)
    db.delete(target)
    db.commit()
    return {"ok": True}


@app.get("/api/channels/{channel_id}/forum-config")
def get_forum_config(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel or channel.channel_type != "forum":
        raise HTTPException(status_code=404, detail="Форумный канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    config = db.get(ForumChannelConfig, channel_id)
    return {
        "layout": config.layout if config else "list",
        "guidelines": config.guidelines if config else "",
        "require_tag": config.require_tag if config else False,
    }


@app.patch("/api/channels/{channel_id}/forum-config")
def update_forum_config(channel_id: int, body: ForumConfigBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel or channel.channel_type != "forum":
        raise HTTPException(status_code=404, detail="Форумный канал не найден")
    require_channel_manager(db, channel, user)
    config = db.get(ForumChannelConfig, channel_id)
    if config is None:
        config = ForumChannelConfig(channel_id=channel_id)
        db.add(config)
    config.layout = body.layout
    config.guidelines = body.guidelines.strip()
    config.require_tag = body.require_tag
    db.commit()
    return {"ok": True, "layout": config.layout, "guidelines": config.guidelines, "require_tag": config.require_tag}


@app.get("/api/channels/{channel_id}/forum-tags")
def list_forum_tags(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel or channel.channel_type != "forum":
        raise HTTPException(status_code=404, detail="Форумный канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    rows = db.scalars(select(ForumTag).where(ForumTag.channel_id == channel_id).order_by(ForumTag.position, ForumTag.id)).all()
    return [{"id": item.id, "name": item.name, "emoji": item.emoji, "position": item.position} for item in rows]


@app.post("/api/channels/{channel_id}/forum-tags")
def create_forum_tag(channel_id: int, body: ForumTagBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel or channel.channel_type != "forum":
        raise HTTPException(status_code=404, detail="Форумный канал не найден")
    require_channel_manager(db, channel, user)
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Название тега не может быть пустым")
    count = db.scalar(select(func.count(ForumTag.id)).where(ForumTag.channel_id == channel_id)) or 0
    if count >= 20:
        raise HTTPException(status_code=400, detail="В одном форуме может быть не более 20 тегов")
    tag = ForumTag(channel_id=channel_id, name=name, emoji=body.emoji.strip(), position=int(count))
    db.add(tag)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Тег с таким названием уже существует")
    db.refresh(tag)
    return {"id": tag.id, "name": tag.name, "emoji": tag.emoji, "position": tag.position}


@app.patch("/api/channels/{channel_id}/forum-tags/{tag_id}")
def update_forum_tag(channel_id: int, tag_id: int, body: ForumTagBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel or channel.channel_type != "forum":
        raise HTTPException(status_code=404, detail="Форумный канал не найден")
    require_channel_manager(db, channel, user)
    tag = db.get(ForumTag, tag_id)
    if not tag or tag.channel_id != channel_id:
        raise HTTPException(status_code=404, detail="Тег не найден")
    tag.name = body.name.strip()
    if not tag.name:
        raise HTTPException(status_code=422, detail="Название тега не может быть пустым")
    tag.emoji = body.emoji.strip()
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Тег с таким названием уже существует")
    return {"ok": True, "id": tag.id, "name": tag.name, "emoji": tag.emoji}


@app.delete("/api/channels/{channel_id}/forum-tags/{tag_id}")
def delete_forum_tag(channel_id: int, tag_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel or channel.channel_type != "forum":
        raise HTTPException(status_code=404, detail="Форумный канал не найден")
    require_channel_manager(db, channel, user)
    tag = db.get(ForumTag, tag_id)
    if not tag or tag.channel_id != channel_id:
        raise HTTPException(status_code=404, detail="Тег не найден")
    db.query(MessageForumTag).filter(MessageForumTag.tag_id == tag_id).delete(synchronize_session=False)
    db.delete(tag)
    db.commit()
    return {"ok": True}


@app.get("/api/channels/{channel_id}/announcement-follows")
def list_announcement_follows(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    source = db.get(Channel, channel_id)
    if not source:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_permission(db, source, user.id, "view_channel")
    source_settings = db.get(ChannelSettings, channel_id)
    if not source_settings or not source_settings.announcement:
        raise HTTPException(status_code=400, detail="Этот канал не является каналом объявлений")
    membership = membership_for(db, source.community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Список подписок доступен владельцу и администраторам")
    follows = db.scalars(select(AnnouncementFollow).where(AnnouncementFollow.source_channel_id == channel_id)).all()
    result = []
    for follow in follows:
        target = db.get(Channel, follow.follower_channel_id)
        target_community = db.get(Community, target.community_id) if target else None
        if target and target_community:
            result.append({
                "id": follow.id,
                "channel_id": target.id,
                "channel_name": target.name,
                "server_id": target.community_id,
                "server_name": target_community.name,
            })
    return result


@app.post("/api/channels/{channel_id}/announcement-follows")
def create_announcement_follow(channel_id: int, body: AnnouncementFollowBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    source = db.get(Channel, channel_id)
    target = db.get(Channel, body.follower_channel_id)
    if not source or not target:
        raise HTTPException(status_code=404, detail="Исходный или целевой канал не найден")
    if source.channel_type != "text" or target.channel_type != "text":
        raise HTTPException(status_code=422, detail="Подписывать можно только текстовые каналы")
    source_settings = db.get(ChannelSettings, source.id)
    if not source_settings or not source_settings.announcement:
        raise HTTPException(status_code=400, detail="Сначала включи режим канала объявлений")
    membership_for(db, source.community_id, user.id)
    target_membership = membership_for(db, target.community_id, user.id)
    if not can_manage(target_membership):
        raise HTTPException(status_code=403, detail="Управлять подпиской может владелец или администратор целевого сервера")
    require_channel_permission(db, target, user.id, "view_channel")
    require_channel_permission(db, target, user.id, "send_messages", "У тебя нет права отправлять сообщения в целевой канал")
    if source.id == target.id:
        raise HTTPException(status_code=400, detail="Нельзя подписать канал на самого себя")
    target_settings = db.get(ChannelSettings, target.id)
    if target_settings and target_settings.announcement:
        raise HTTPException(status_code=400, detail="Нельзя использовать другой канал объявлений как цель подписки")
    existing = db.scalar(select(AnnouncementFollow).where(
        AnnouncementFollow.source_channel_id == source.id,
        AnnouncementFollow.follower_channel_id == target.id,
    ))
    if existing:
        raise HTTPException(status_code=409, detail="Этот канал уже подписан на объявления")
    follow = AnnouncementFollow(source_channel_id=source.id, follower_channel_id=target.id, created_by=user.id)
    db.add(follow)
    db.commit()
    db.refresh(follow)
    return {"id": follow.id, "channel_id": target.id, "channel_name": target.name, "server_id": target.community_id, "server_name": db.get(Community, target.community_id).name}


@app.delete("/api/channels/{channel_id}/announcement-follows/{follow_id}")
def delete_announcement_follow(channel_id: int, follow_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    follow = db.get(AnnouncementFollow, follow_id)
    if not follow or follow.source_channel_id != channel_id:
        raise HTTPException(status_code=404, detail="Подписка не найдена")
    source = db.get(Channel, follow.source_channel_id)
    target = db.get(Channel, follow.follower_channel_id)
    allowed = False
    if source:
        source_membership = db.scalar(select(Membership).where(
            Membership.community_id == source.community_id, Membership.user_id == user.id
        ))
        allowed = bool(source_membership and can_manage(source_membership))
    if not allowed and target:
        target_membership = db.scalar(select(Membership).where(
            Membership.community_id == target.community_id, Membership.user_id == user.id
        ))
        allowed = bool(target_membership and can_manage(target_membership))
    if not allowed:
        raise HTTPException(status_code=403, detail="Нет прав для удаления этой подписки")
    db.delete(follow)
    db.commit()
    return {"ok": True}


@app.get("/api/channels/{channel_id}/messages")
def channel_messages(channel_id: int, before: Optional[int] = None, limit: int = 60,
                     db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "read_history", "Нет права читать историю этого канала")
    limit = max(1, min(limit, 100))
    statement = select(Message, User).join(User, User.id == Message.author_id).where(Message.channel_id == channel_id)
    if before:
        statement = statement.where(Message.id < before)
    rows = db.execute(statement.order_by(desc(Message.id)).limit(limit)).all()
    return [message_payload(message, author, db) for message, author in reversed(rows)]


@app.post("/api/channels/{channel_id}/uploads")
async def upload_channel_attachment(channel_id: int, file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "attach_files", "У тебя нет права прикреплять файлы в этом канале")
    membership = membership_for(db, channel.community_id, user.id)
    advanced = load_server_advanced_settings(db, channel.community_id)
    staff = is_server_staff(membership)
    if not staff and not advanced["allow_member_attachments"]:
        raise HTTPException(status_code=403, detail="Загрузка файлов отключена настройками сервера")
    data, content_type = await read_verified_upload(file, image_only=False)
    if len(data) > int(advanced["max_attachment_size_mb"]) * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"Максимальный размер файла — {advanced['max_attachment_size_mb']} МБ")
    if not staff:
        if content_type.startswith("image/") and not advanced["allow_images"]:
            raise HTTPException(status_code=403, detail="Изображения отключены настройками сервера")
        if content_type == "image/gif" and not advanced["allow_gifs"]:
            raise HTTPException(status_code=403, detail="GIF отключены настройками сервера")
        if not content_type.startswith("image/") and not advanced["allow_documents"]:
            raise HTTPException(status_code=403, detail="Документы отключены настройками сервера")
    item = Attachment(
        owner_id=user.id, channel_id=channel_id, purpose="channel",
        filename=safe_filename(file.filename), content_type=content_type,
        size=len(data), data=data,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return attachment_payload(item)


@app.get("/api/attachments/{attachment_id}")
def get_attachment(attachment_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    item = db.get(Attachment, attachment_id)
    if not item:
        raise HTTPException(status_code=404, detail="Файл не найден")
    if item.purpose == "channel":
        if item.channel_id is None:
            raise HTTPException(status_code=404, detail="Файл не найден")
        channel = db.get(Channel, item.channel_id)
        if channel is None:
            raise HTTPException(status_code=404, detail="Файл не найден")
        require_channel_permission(db, channel, user.id, "view_channel")
        if item.message_id is not None:
            require_channel_permission(db, channel, user.id, "read_history", "Нет доступа к истории канала")
        elif item.owner_id == user.id:
            require_channel_permission(db, channel, user.id, "attach_files", "Нет доступа к этому вложению")
        if item.message_id is None and item.owner_id != user.id:
            raise HTTPException(status_code=403, detail="Файл ещё не прикреплён к сообщению")
    elif item.purpose == "dm":
        link = db.scalar(select(DirectMessageAttachment).where(DirectMessageAttachment.attachment_id == item.id))
        dm = db.get(DirectMessage, link.dm_message_id) if link else None
        if dm is None or user.id not in (dm.sender_id, dm.recipient_id):
            raise HTTPException(status_code=403, detail="Нет доступа к файлу")
    elif item.purpose in ("server_emoji", "server_sticker"):
        if item.purpose == "server_emoji":
            asset = db.scalar(select(CommunityEmoji).where(CommunityEmoji.attachment_id == item.id))
        else:
            asset = db.scalar(select(CommunitySticker).where(CommunitySticker.attachment_id == item.id))
        if not asset:
            raise HTTPException(status_code=404, detail="Элемент сообщества не найден")
        membership_for(db, asset.community_id, user.id)
    elif item.purpose in ("server_icon", "server_banner"):
        settings = db.scalar(select(CommunitySettings).where(
            or_(
                CommunitySettings.icon_attachment_id == item.id,
                CommunitySettings.banner_attachment_id == item.id,
            )
        ))
        if not settings:
            raise HTTPException(status_code=404, detail="Оформление сервера не найдено")
        membership_for(db, settings.community_id, user.id)
    elif item.owner_id != user.id and item.purpose not in ("profile_avatar", "profile_banner"):
        raise HTTPException(status_code=403, detail="Нет доступа к файлу")
    return Response(
        content=item.data, media_type=item.content_type,
        headers={
            "Content-Disposition": f"inline; filename*=UTF-8''{quote(item.filename)}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, max-age=3600",
        },
    )


@app.post("/api/channels/{channel_id}/messages")
async def send_channel_message(channel_id: int, body: MessageBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "send_messages", "У тебя нет права отправлять сообщения в этом канале")
    if is_user_timed_out(db, channel.community_id, user.id):
        raise HTTPException(status_code=403, detail="Тебе временно запрещено отправлять сообщения")
    settings = db.get(ChannelSettings, channel_id)
    if settings and settings.slowmode_seconds:
        last_message = db.scalar(select(Message).where(
            Message.channel_id == channel_id, Message.author_id == user.id
        ).order_by(desc(Message.created_at)).limit(1))
        if last_message:
            sent_at = last_message.created_at if last_message.created_at.tzinfo else last_message.created_at.replace(tzinfo=timezone.utc)
            wait = settings.slowmode_seconds - (datetime.now(timezone.utc) - sent_at).total_seconds()
            if wait > 0:
                raise HTTPException(status_code=429, detail=f"Подожди ещё {int(wait) + 1} сек. перед следующим сообщением")
    content = body.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Пустое сообщение")
    if channel.channel_type != "forum" and body.tag_ids:
        raise HTTPException(status_code=400, detail="Теги можно выбирать только в форумном канале")
    if len(set(body.tag_ids)) != len(body.tag_ids):
        raise HTTPException(status_code=400, detail="Повторяющиеся теги")
    if body.tag_ids:
        selected_tags = db.scalars(select(ForumTag).where(
            ForumTag.channel_id == channel_id,
            ForumTag.id.in_(body.tag_ids),
        )).all()
        if len(selected_tags) != len(body.tag_ids):
            raise HTTPException(status_code=400, detail="Один из тегов не принадлежит этому форуму")
    else:
        selected_tags = []
    if channel.channel_type == "forum":
        forum_config = db.get(ForumChannelConfig, channel_id)
        if forum_config and forum_config.require_tag and not selected_tags:
            raise HTTPException(status_code=400, detail="Перед публикацией выбери хотя бы один тег")
    enforce_server_message_policy(db, channel, user, content)
    advanced = load_server_advanced_settings(db, channel.community_id)
    membership = membership_for(db, channel.community_id, user.id)
    if body.attachment_ids and not is_server_staff(membership) and not advanced["allow_member_attachments"]:
        raise HTTPException(status_code=403, detail="Вложения отключены настройками сервера")
    if len(set(body.attachment_ids)) != len(body.attachment_ids):
        raise HTTPException(status_code=400, detail="Повторяющиеся вложения")
    attachments = []
    if body.attachment_ids:
        require_channel_permission(db, channel, user.id, "attach_files", "У тебя нет права прикреплять файлы в этом канале")
        attachments = db.scalars(select(Attachment).where(
            Attachment.id.in_(body.attachment_ids),
            Attachment.owner_id == user.id,
            Attachment.channel_id == channel_id,
            Attachment.purpose == "channel",
            Attachment.message_id.is_(None),
        )).all()
        if len(attachments) != len(body.attachment_ids):
            raise HTTPException(status_code=400, detail="Одно из вложений недоступно")
        if any(item.size > int(advanced["max_attachment_size_mb"]) * 1024 * 1024 for item in attachments):
            raise HTTPException(status_code=413, detail=f"Максимальный размер файла — {advanced['max_attachment_size_mb']} МБ")
    message = Message(channel_id=channel_id, author_id=user.id, content=content)
    db.add(message)
    db.flush()
    if channel.channel_type == "forum":
        # Forum posts are messages with a dedicated discussion thread.
        db.add(MessageThread(
            channel_id=channel_id, parent_message_id=message.id,
            title=content[:100].strip() or "Обсуждение", created_by=user.id,
        ))
        for tag in selected_tags:
            db.add(MessageForumTag(message_id=message.id, tag_id=tag.id))
    for attachment in attachments:
        attachment.message_id = message.id
    db.commit()
    db.refresh(message)
    mentioned_names = set(re.findall(r"@([a-zA-Z0-9_]{3,24})", content))
    if mentioned_names:
        mentioned_users = db.scalars(select(User).join(Membership, Membership.user_id == User.id).where(
            Membership.community_id == channel.community_id,
            User.username.in_(mentioned_names),
            User.id != user.id,
        )).all()
        muted_user_ids = set(db.scalars(select(ChannelMute.user_id).where(
            ChannelMute.channel_id == channel_id, ChannelMute.muted.is_(True)
        )).all())
        for mentioned in mentioned_users:
            if mentioned.id not in muted_user_ids:
                notify_user(db, mentioned.id, "mention", "Тебя упомянули", content[:180], f"/?server={channel.community_id}&channel={channel_id}&message={message.id}")
        if mentioned_users:
            db.commit()
    payload = message_payload(message, user, db)
    source_channel_settings = db.get(ChannelSettings, channel_id)
    mirror_broadcasts = []
    if source_channel_settings and source_channel_settings.announcement and is_server_staff(membership):
        follows = db.scalars(select(AnnouncementFollow).where(
            AnnouncementFollow.source_channel_id == channel_id
        )).all()
        for follow in follows:
            target_channel = db.get(Channel, follow.follower_channel_id)
            if not target_channel:
                continue
            # The subscription was authorized when it was created. The source publisher
            # does not need to be a member of every destination community.
            mirror = Message(channel_id=target_channel.id, author_id=user.id, content=content)
            db.add(mirror)
            db.flush()
            db.add(AnnouncementMirrorMeta(
                message_id=mirror.id,
                original_message_id=message.id,
                source_channel_id=channel_id,
            ))
            source_attachments = db.scalars(select(Attachment).where(Attachment.message_id == message.id)).all()
            for source_attachment in source_attachments:
                db.add(Attachment(
                    owner_id=user.id,
                    channel_id=target_channel.id,
                    message_id=mirror.id,
                    purpose="channel",
                    filename=source_attachment.filename,
                    content_type=source_attachment.content_type,
                    size=source_attachment.size,
                    data=source_attachment.data,
                ))
            db.flush()
            mirror_broadcasts.append((target_channel.id, message_payload(mirror, user, db)))
        db.commit()
    for target_channel_id, mirror_payload in mirror_broadcasts:
        for client in list(channel_sockets.get(target_channel_id, set())):
            try:
                await client.send_json({"type": "message", "message": mirror_payload})
            except Exception:
                channel_sockets.get(target_channel_id, set()).discard(client)
    for client in list(channel_sockets.get(channel_id, set())):
        try:
            await client.send_json({"type": "message", "message": payload})
        except Exception:
            channel_sockets.get(channel_id, set()).discard(client)
    return payload


@app.post("/api/dms/{other_user_id}/uploads")
async def upload_dm_attachment(other_user_id: int, file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    if other_user_id == user.id or not db.get(User, other_user_id):
        raise HTTPException(status_code=404, detail="Получатель не найден")
    if not can_send_direct_message(db, user.id, other_user_id):
        raise HTTPException(status_code=403, detail="Настройки конфиденциальности получателя не разрешают отправлять ему файлы")
    data, content_type = await read_verified_upload(file, image_only=False, max_bytes=user_upload_limit(db, user.id))
    item = Attachment(
        owner_id=user.id, purpose="dm", filename=safe_filename(file.filename),
        content_type=content_type, size=len(data), data=data,
    )
    db.add(item)
    db.flush()
    db.add(DirectMessageUpload(attachment_id=item.id, sender_id=user.id, recipient_id=other_user_id))
    db.commit()
    db.refresh(item)
    return attachment_payload(item)


@app.get("/api/dm-groups")
def list_dm_groups(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(
        select(DMGroup)
        .join(DMGroupMember, DMGroupMember.group_id == DMGroup.id)
        .where(DMGroupMember.user_id == user.id)
        .order_by(desc(DMGroup.created_at))
    ).all()
    return [dm_group_payload(db, group, user.id) for group in rows]


@app.post("/api/dm-groups")
def create_dm_group(body: DMGroupCreateBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    participant_ids = list(dict.fromkeys(body.user_ids))
    if len(participant_ids) < 2:
        raise HTTPException(status_code=400, detail="Выбери минимум двух друзей")
    if user.id in participant_ids:
        raise HTTPException(status_code=400, detail="Твой аккаунт добавляется автоматически")
    people = db.scalars(select(User).where(User.id.in_(participant_ids))).all()
    if len(people) != len(participant_ids):
        raise HTTPException(status_code=404, detail="Один из пользователей не найден")
    for person in people:
        if not can_send_direct_message(db, user.id, person.id):
            raise HTTPException(status_code=403, detail=f"Настройки приватности пользователя @{person.username} не позволяют добавить его в группу")
    group = DMGroup(name=body.name.strip() or "Новая группа", owner_id=user.id)
    db.add(group)
    db.flush()
    db.add(DMGroupMember(group_id=group.id, user_id=user.id))
    for person in people:
        db.add(DMGroupMember(group_id=group.id, user_id=person.id))
        notify_user(db, person.id, "group_dm", "Тебя добавили в групповой чат", group.name, f"/?group_dm={group.id}")
    db.commit()
    db.refresh(group)
    return dm_group_payload(db, group, user.id)


@app.get("/api/dm-groups/{group_id}")
def get_dm_group(group_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_dm_group_member(db, group_id, user.id)
    group = db.get(DMGroup, group_id)
    return dm_group_payload(db, group, user.id)


@app.patch("/api/dm-groups/{group_id}")
def rename_dm_group(group_id: int, body: DMGroupNameBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_dm_group_member(db, group_id, user.id)
    group = db.get(DMGroup, group_id)
    if group.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Название группы может менять её создатель")
    group.name = body.name.strip()
    db.commit()
    return dm_group_payload(db, group, user.id)


@app.post("/api/dm-groups/{group_id}/members")
def add_dm_group_member(group_id: int, body: DMGroupMemberBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_dm_group_member(db, group_id, user.id)
    group = db.get(DMGroup, group_id)
    if group.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Добавлять участников может создатель группы")
    if body.user_id == user.id:
        raise HTTPException(status_code=400, detail="Ты уже состоишь в этой группе")
    person = db.get(User, body.user_id)
    if not person:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if db.get(DMGroupMember, (group_id, body.user_id)):
        raise HTTPException(status_code=409, detail="Пользователь уже состоит в группе")
    member_count = db.scalar(select(func.count()).select_from(DMGroupMember).where(DMGroupMember.group_id == group_id)) or 0
    if member_count >= 10:
        raise HTTPException(status_code=400, detail="В одной группе может быть не больше 10 участников")
    existing_ids = db.scalars(select(DMGroupMember.user_id).where(DMGroupMember.group_id == group_id)).all()
    if blocked_either_way(db, user.id, person.id) or any(blocked_either_way(db, member_id, person.id) for member_id in existing_ids):
        raise HTTPException(status_code=403, detail="Нельзя добавить пользователя из-за действующей блокировки")
    if not can_send_direct_message(db, user.id, person.id):
        raise HTTPException(status_code=403, detail="Настройки приватности пользователя не разрешают добавление")
    db.add(DMGroupMember(group_id=group_id, user_id=person.id))
    notify_user(db, person.id, "group_dm", "Тебя добавили в групповой чат", group.name, f"/?group_dm={group.id}")
    db.commit()
    return dm_group_payload(db, group, user.id)


@app.delete("/api/dm-groups/{group_id}/members/me")
def leave_dm_group(group_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_dm_group_member(db, group_id, user.id)
    group = db.get(DMGroup, group_id)
    db.delete(db.get(DMGroupMember, (group_id, user.id)))
    remaining = db.scalars(select(DMGroupMember).where(
        DMGroupMember.group_id == group_id,
        DMGroupMember.user_id != user.id,
    ).order_by(DMGroupMember.joined_at)).all()
    if not remaining:
        db.delete(group)
    elif group.owner_id == user.id:
        group.owner_id = remaining[0].user_id
    db.commit()
    return {"ok": True}


@app.get("/api/dm-groups/{group_id}/messages")
def get_dm_group_messages(group_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    member = require_dm_group_member(db, group_id, user.id)
    rows = db.execute(
        select(DMGroupMessage, User)
        .join(User, User.id == DMGroupMessage.sender_id)
        .where(DMGroupMessage.group_id == group_id)
        .order_by(DMGroupMessage.id)
        .limit(200)
    ).all()
    if rows:
        member.last_read_message_id = max(member.last_read_message_id, rows[-1][0].id)
        db.commit()
    return [dm_group_message_payload(message, sender) for message, sender in rows]


@app.post("/api/dm-groups/{group_id}/messages")
async def send_dm_group_message(group_id: int, body: DMGroupMessageBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    require_dm_group_member(db, group_id, user.id)
    group = db.get(DMGroup, group_id)
    content = body.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Пустое сообщение")
    message = DMGroupMessage(group_id=group_id, sender_id=user.id, content=content)
    db.add(message)
    db.commit()
    db.refresh(message)
    payload = dm_group_message_payload(message, user)
    member_ids = db.scalars(select(DMGroupMember.user_id).where(DMGroupMember.group_id == group_id, DMGroupMember.user_id != user.id)).all()
    for member_id in member_ids:
        notify_user(db, member_id, "group_dm_message", "Новое сообщение в группе", content[:160], f"/?group_dm={group_id}")
    db.commit()
    await broadcast_dm_group_message(group_id, payload)
    return payload


@app.post("/api/dm-groups/{group_id}/read")
def read_dm_group(group_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    member = require_dm_group_member(db, group_id, user.id)
    latest = db.scalar(select(DMGroupMessage.id).where(DMGroupMessage.group_id == group_id).order_by(desc(DMGroupMessage.id)).limit(1)) or 0
    member.last_read_message_id = max(member.last_read_message_id, latest)
    db.commit()
    return {"ok": True}


@app.get("/api/dms/{other_user_id}")
def get_dm(other_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if other_user_id == user.id:
        raise HTTPException(status_code=404, detail="Нельзя открыть личный чат с самим собой")
    other = db.get(User, other_user_id)
    if not other:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if blocked_either_way(db, user.id, other_user_id):
        raise HTTPException(status_code=403, detail="Личные сообщения недоступны из-за блокировки")
    rows = db.execute(
        select(DirectMessage, User).join(User, User.id == DirectMessage.sender_id).where(or_(
            (DirectMessage.sender_id == user.id) & (DirectMessage.recipient_id == other_user_id),
            (DirectMessage.sender_id == other_user_id) & (DirectMessage.recipient_id == user.id),
        )).order_by(DirectMessage.id).limit(200)
    ).all()
    db.query(DirectMessage).filter(DirectMessage.sender_id == other_user_id, DirectMessage.recipient_id == user.id).update({"read": True})
    db.commit()
    return [dm_payload(message, sender, db) for message, sender in rows]


async def broadcast_dm_message(sender_id: int, recipient_id: int, payload: dict) -> None:
    pair = tuple(sorted((sender_id, recipient_id)))
    clients = dm_sockets.get(pair, set())
    packet = {"type": "dm_message", "message": payload}
    for client in list(clients):
        try:
            await client.send_json(packet)
        except Exception:
            clients.discard(client)
            dm_socket_users.pop(client, None)


@app.post("/api/dms/{other_user_id}")
async def send_dm(other_user_id: int, body: MessageBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if other_user_id == user.id or not db.get(User, other_user_id):
        raise HTTPException(status_code=404, detail="Получатель не найден")
    if not can_send_direct_message(db, user.id, other_user_id):
        raise HTTPException(status_code=403, detail="Настройки конфиденциальности получателя не разрешают новые личные сообщения")
    content = body.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Пустое сообщение")
    if len(set(body.attachment_ids)) != len(body.attachment_ids):
        raise HTTPException(status_code=400, detail="Повторяющиеся вложения")
    attachments = []
    pending_uploads = []
    if body.attachment_ids:
        pending_uploads = db.scalars(select(DirectMessageUpload).where(
            DirectMessageUpload.attachment_id.in_(body.attachment_ids),
            DirectMessageUpload.sender_id == user.id,
            DirectMessageUpload.recipient_id == other_user_id,
        )).all()
        if len(pending_uploads) != len(body.attachment_ids):
            raise HTTPException(status_code=400, detail="Одно из вложений недоступно для этого чата")
        attachments = db.scalars(select(Attachment).where(
            Attachment.id.in_(body.attachment_ids),
            Attachment.owner_id == user.id,
            Attachment.purpose == "dm",
        )).all()
        if len(attachments) != len(body.attachment_ids):
            raise HTTPException(status_code=400, detail="Одно из вложений не найдено")
    message = DirectMessage(sender_id=user.id, recipient_id=other_user_id, content=content)
    db.add(message)
    db.flush()
    for attachment in attachments:
        db.add(DirectMessageAttachment(dm_message_id=message.id, attachment_id=attachment.id))
    for pending in pending_uploads:
        db.delete(pending)
    db.commit()
    db.refresh(message)
    notify_user(db, other_user_id, "message", "Новое личное сообщение", content[:180], f"/?dm={user.id}")
    db.commit()
    payload = dm_payload(message, user, db)
    await broadcast_dm_message(user.id, other_user_id, payload)
    return payload


def is_user_timed_out(db: Session, community_id: int, user_id: int) -> bool:
    now = datetime.now(timezone.utc)
    actions = db.scalars(select(ServerModerationAction).where(
        ServerModerationAction.community_id == community_id,
        ServerModerationAction.target_user_id == user_id,
        ServerModerationAction.action == "timeout",
    ).order_by(desc(ServerModerationAction.created_at)).limit(1)).all()
    if not actions:
        return False
    expiry = actions[0].expires_at
    if not expiry:
        return False
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return expiry > now


def poll_payload(db: Session, poll: Poll, user_id: int) -> dict:
    options = db.scalars(select(PollOption).where(PollOption.poll_id == poll.id).order_by(PollOption.position)).all()
    votes = db.scalars(select(PollVote).where(PollVote.poll_id == poll.id)).all()
    counts = {}
    mine = []
    for vote in votes:
        counts[vote.option_id] = counts.get(vote.option_id, 0) + 1
        if vote.user_id == user_id:
            mine.append(vote.option_id)
    expiry_value = poll.expires_at
    if expiry_value and expiry_value.tzinfo is None:
        expiry_value = expiry_value.replace(tzinfo=timezone.utc)
    expiry = expiry_value.isoformat() if expiry_value else None
    ended = bool(expiry_value and expiry_value <= datetime.now(timezone.utc))
    return {
        "id": poll.id, "message_id": poll.message_id, "question": poll.question,
        "multiple_choice": poll.multiple_choice, "expires_at": expiry, "ended": ended,
        "total_votes": len(votes), "my_votes": mine,
        "options": [{"id": option.id, "text": option.text, "votes": counts.get(option.id, 0)} for option in options],
    }


@app.get("/api/channels/{channel_id}/settings")
def get_channel_settings(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    settings = db.get(ChannelSettings, channel_id)
    return {
        "channel_id": channel_id,
        "topic": settings.topic if settings else "",
        "slowmode_seconds": settings.slowmode_seconds if settings else 0,
        "announcement": settings.announcement if settings else False,
    }


@app.patch("/api/channels/{channel_id}/settings")
def update_channel_settings(channel_id: int, body: ChannelSettingsBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership = require_channel_manager(db, channel, user)
    settings = db.get(ChannelSettings, channel_id)
    if settings is None:
        settings = ChannelSettings(channel_id=channel_id)
        db.add(settings)
    settings.topic = body.topic.strip()
    settings.slowmode_seconds = body.slowmode_seconds
    settings.announcement = body.announcement
    db.commit()
    return {"ok": True}


def permission_override_payload(db: Session, model, resource_field, resource_id: int) -> list[dict]:
    rows = db.scalars(select(model).where(resource_field == resource_id)).all()
    return [{"target_type": row.target_type, "target_id": row.target_id, "permission": row.permission, "effect": row.effect} for row in rows]


def validate_permission_target(db: Session, community_id: int, body: ChannelPermissionBody):
    if body.target_type == "role":
        if body.target_id in ("everyone", "member", "moderator", "admin", "owner"):
            return
        try:
            target_role_id = int(body.target_id)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Некорректный ID роли")
        role = db.get(CommunityRole, target_role_id)
        if not role or role.community_id != community_id:
            raise HTTPException(status_code=404, detail="Роль не найдена на сервере")
        return
    try:
        target_id = int(body.target_id)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Некорректный ID участника")
    if target_id <= 0 or not db.scalar(select(Membership.id).where(
        Membership.community_id == community_id, Membership.user_id == target_id
    )):
        raise HTTPException(status_code=404, detail="Участник не найден на сервере")


def upsert_permission_override(db: Session, model, resource_field, resource_id: int, body: ChannelPermissionBody):
    if body.permission not in CHANNEL_PERMISSION_LABELS:
        raise HTTPException(status_code=400, detail="Неизвестное право доступа")
    if body.target_type == "role" and body.target_id not in ("everyone", "member", "moderator", "admin", "owner") and not body.target_id.isdigit():
        raise HTTPException(status_code=400, detail="Неизвестная роль")
    existing = db.scalar(select(model).where(
        resource_field == resource_id,
        model.target_type == body.target_type,
        model.target_id == body.target_id,
        model.permission == body.permission,
    ))
    if body.effect == "inherit":
        if existing:
            db.delete(existing)
    elif existing:
        existing.effect = body.effect
    else:
        db.add(model(
            **{resource_field.key: resource_id},
            target_type=body.target_type, target_id=body.target_id,
            permission=body.permission, effect=body.effect,
        ))


@app.get("/api/channels/{channel_id}/permissions")
def get_channel_permissions(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership = membership_for(db, channel.community_id, user.id)
    if not can_manage_channel_settings(db, channel, membership, user.id):
        raise HTTPException(status_code=403, detail="Нужно право «Управлять каналом»")
    category_id = channel_category_id(db, channel_id)
    return {
        "channel_id": channel_id, "category_id": category_id,
        "is_private": channel_is_private(db, channel_id),
        "synced": bool(category_id and not channel_is_private(db, channel_id) and not db.scalar(select(ChannelPermissionOverride.id).where(ChannelPermissionOverride.channel_id == channel_id))),
        "overrides": permission_override_payload(db, ChannelPermissionOverride, ChannelPermissionOverride.channel_id, channel_id),
        "permissions": CHANNEL_PERMISSION_LABELS,
        "roles": [{"id": role, "name": name} for role, name in (
            ("everyone", "@everyone"), ("member", "Участник"), ("moderator", "Модератор"),
            ("admin", "Администратор"), ("owner", "Владелец"),
        )] + [{"id": role.id, "name": role.name} for role in db.scalars(select(CommunityRole).where(
            CommunityRole.community_id == channel.community_id
        ).order_by(CommunityRole.position, CommunityRole.id)).all()],
        "members": [{
            "id": item.id, "name": item.display_name, "username": item.username
        } for item in db.scalars(select(User).join(Membership, Membership.user_id == User.id).where(
            Membership.community_id == channel.community_id
        ).order_by(User.username).limit(200)).all()],
    }


@app.patch("/api/channels/{channel_id}/permissions")
def update_channel_permission(channel_id: int, body: ChannelPermissionBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership = require_channel_manager(db, channel, user)
    if not can_manage(membership) and not channel_permission_allowed(db, channel, membership, user.id, "manage_permissions"):
        raise HTTPException(status_code=403, detail="Недостаточно прав для изменения разрешений")
    validate_permission_target(db, channel.community_id, body)
    upsert_permission_override(db, ChannelPermissionOverride, ChannelPermissionOverride.channel_id, channel_id, body)
    db.commit()
    return {"ok": True, "overrides": permission_override_payload(db, ChannelPermissionOverride, ChannelPermissionOverride.channel_id, channel_id)}


@app.put("/api/channels/{channel_id}/private")
def set_channel_private(channel_id: int, body: ChannelPrivateBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_manager(db, channel, user)
    settings = db.get(ChannelAccessSettings, channel_id)
    if settings is None:
        settings = ChannelAccessSettings(channel_id=channel_id, is_private=body.enabled)
        db.add(settings)
    else:
        settings.is_private = body.enabled
    db.commit()
    return {"ok": True, "is_private": body.enabled}


@app.post("/api/channels/{channel_id}/permissions/sync")
def sync_channel_permissions(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_manager(db, channel, user)
    category_id = channel_category_id(db, channel_id)
    if not category_id:
        raise HTTPException(status_code=400, detail="Сначала помести канал в категорию")
    db.query(ChannelPermissionOverride).filter(ChannelPermissionOverride.channel_id == channel_id).delete(synchronize_session=False)
    access = db.get(ChannelAccessSettings, channel_id)
    if access:
        access.is_private = False
    db.commit()
    return {"ok": True, "synced": True, "category_id": category_id}


@app.get("/api/categories/{category_id}/permissions")
def get_category_permissions(category_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    category = db.get(ChannelCategory, category_id)
    if not category:
        raise HTTPException(status_code=404, detail="Категория не найдена")
    membership = membership_for(db, category.community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Управлять правами категории могут владелец и администраторы")
    return {
        "category_id": category_id,
        "overrides": permission_override_payload(db, CategoryPermissionOverride, CategoryPermissionOverride.category_id, category_id),
        "permissions": CHANNEL_PERMISSION_LABELS,
        "roles": [{"id": role, "name": name} for role, name in (
            ("everyone", "@everyone"), ("member", "Участник"), ("moderator", "Модератор"),
            ("admin", "Администратор"), ("owner", "Владелец"),
        )] + [{"id": role.id, "name": role.name} for role in db.scalars(select(CommunityRole).where(
            CommunityRole.community_id == category.community_id
        ).order_by(CommunityRole.position, CommunityRole.id)).all()],
        "members": [{
            "id": item.id, "name": item.display_name, "username": item.username
        } for item in db.scalars(select(User).join(Membership, Membership.user_id == User.id).where(
            Membership.community_id == category.community_id
        ).order_by(User.username).limit(200)).all()],
    }


@app.patch("/api/categories/{category_id}/permissions")
def update_category_permission(category_id: int, body: ChannelPermissionBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    category = db.get(ChannelCategory, category_id)
    if not category:
        raise HTTPException(status_code=404, detail="Категория не найдена")
    membership = membership_for(db, category.community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Управлять правами категории могут владелец и администраторы")
    validate_permission_target(db, category.community_id, body)
    upsert_permission_override(db, CategoryPermissionOverride, CategoryPermissionOverride.category_id, category_id, body)
    db.commit()
    return {"ok": True, "overrides": permission_override_payload(db, CategoryPermissionOverride, CategoryPermissionOverride.category_id, category_id)}


@app.get("/api/channels/{channel_id}/invites")
def list_channel_invites(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership = membership_for(db, channel.community_id, user.id)
    if not can_manage_channel_settings(db, channel, membership, user.id):
        raise HTTPException(status_code=403, detail="Недостаточно прав для управления приглашениями канала")
    rows = db.scalars(select(ChannelInvite).where(ChannelInvite.channel_id == channel_id).order_by(desc(ChannelInvite.created_at))).all()
    return [{
        "code": row.code, "created_at": row.created_at.isoformat(),
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "max_uses": row.max_uses, "uses": row.uses,
        "url": f"/?channel_invite={row.code}",
    } for row in rows]


@app.post("/api/channels/{channel_id}/invites")
def create_channel_invite(channel_id: int, body: ChannelInviteBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership = membership_for(db, channel.community_id, user.id)
    if not can_manage_channel_settings(db, channel, membership, user.id) and not channel_permission_allowed(db, channel, membership, user.id, "create_invite"):
        raise HTTPException(status_code=403, detail="Недостаточно прав для создания приглашений")
    expires = datetime.now(timezone.utc) + timedelta(hours=body.max_age_hours) if body.max_age_hours else None
    invite = ChannelInvite(
        code=secrets.token_urlsafe(12), channel_id=channel_id, created_by=user.id,
        expires_at=expires, max_uses=body.max_uses,
    )
    db.add(invite)
    db.commit()
    return {
        "code": invite.code, "url": f"/?channel_invite={invite.code}",
        "created_at": invite.created_at.isoformat(),
        "expires_at": invite.expires_at.isoformat() if invite.expires_at else None,
        "max_uses": invite.max_uses, "uses": invite.uses,
    }


@app.delete("/api/channel-invites/{code}")
def delete_channel_invite(code: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    invite = db.get(ChannelInvite, code)
    if not invite:
        raise HTTPException(status_code=404, detail="Приглашение не найдено")
    channel = db.get(Channel, invite.channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_manager(db, channel, user)
    db.delete(invite)
    db.commit()
    return {"ok": True}


@app.post("/api/channel-invites/{code}/redeem")
def redeem_channel_invite(code: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    invite = db.get(ChannelInvite, code)
    if not invite:
        raise HTTPException(status_code=404, detail="Приглашение не найдено или отозвано")
    channel = db.get(Channel, invite.channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership = membership_for(db, channel.community_id, user.id)
    now = datetime.now(timezone.utc)
    expiry = invite.expires_at
    if expiry and expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry and expiry <= now:
        db.delete(invite)
        db.commit()
        raise HTTPException(status_code=410, detail="Срок приглашения истёк")
    if invite.max_uses and invite.uses >= invite.max_uses:
        raise HTTPException(status_code=410, detail="Лимит использований приглашения исчерпан")
    override = ChannelPermissionOverride(
        channel_id=channel.id, target_type="user", target_id=str(user.id),
        permission="view_channel", effect="allow",
    )
    existing = db.scalar(select(ChannelPermissionOverride).where(
        ChannelPermissionOverride.channel_id == channel.id,
        ChannelPermissionOverride.target_type == "user",
        ChannelPermissionOverride.target_id == str(user.id),
        ChannelPermissionOverride.permission == "view_channel",
    ))
    if existing:
        existing.effect = "allow"
    else:
        db.add(override)
    invite.uses += 1
    db.commit()
    return {"ok": True, "server_id": channel.community_id, "channel_id": channel.id}


@app.post("/api/channels/{channel_id}/mute")
def mute_channel(channel_id: int, muted: bool = Query(True), db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership_for(db, channel.community_id, user.id)
    row = db.scalar(select(ChannelMute).where(ChannelMute.channel_id == channel_id, ChannelMute.user_id == user.id))
    if row is None:
        db.add(ChannelMute(channel_id=channel_id, user_id=user.id, muted=muted))
    else:
        row.muted = muted
    db.commit()
    return {"ok": True, "muted": muted}


@app.patch("/api/channels/{channel_id}/position")
def move_channel(channel_id: int, body: ChannelPositionBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    membership = require_channel_manager(db, channel, user)
    category = None
    if body.category_id is not None:
        category = db.get(ChannelCategory, body.category_id)
        if not category or category.community_id != channel.community_id:
            raise HTTPException(status_code=400, detail="Категория не найдена")
    old_link = db.get(ChannelCategoryLink, channel_id)
    old_category_id = old_link.category_id if old_link else None
    if body.category_id is None:
        if old_link:
            db.delete(old_link)
    elif old_link:
        old_link.category_id = body.category_id
        old_link.position = body.position
    else:
        db.add(ChannelCategoryLink(channel_id=channel_id, category_id=body.category_id, position=body.position))
    siblings = db.scalars(select(ChannelCategoryLink).where(
        ChannelCategoryLink.category_id == body.category_id,
        ChannelCategoryLink.channel_id != channel_id,
    ).order_by(ChannelCategoryLink.position, ChannelCategoryLink.channel_id)).all() if body.category_id is not None else []
    for index, sibling in enumerate(siblings):
        sibling.position = index if index < body.position else index + 1
    db.commit()
    return {"ok": True, "category_id": body.category_id, "position": body.position}


@app.patch("/api/servers/{community_id}/categories/{category_id}/position")
def move_category(community_id: int, category_id: int, body: CategoryPositionBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Перемещать категории могут владелец и администраторы")
    category = db.scalar(select(ChannelCategory).where(
        ChannelCategory.id == category_id, ChannelCategory.community_id == community_id
    ))
    if not category:
        raise HTTPException(status_code=404, detail="Категория не найдена")
    siblings = db.scalars(select(ChannelCategory).where(
        ChannelCategory.community_id == community_id, ChannelCategory.id != category_id
    ).order_by(ChannelCategory.position, ChannelCategory.id)).all()
    target = max(0, min(body.position, len(siblings)))
    for index, sibling in enumerate(siblings):
        sibling.position = index if index < target else index + 1
    category.position = target
    db.commit()
    return {"ok": True, "position": target}


@app.get("/api/channels/{channel_id}/pins")
def list_channel_pins(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    rows = db.execute(
        select(MessagePin, Message, User)
        .join(Message, Message.id == MessagePin.message_id)
        .join(User, User.id == Message.author_id)
        .where(MessagePin.channel_id == channel_id)
        .order_by(desc(MessagePin.created_at))
        .limit(100)
    ).all()
    return [{
        "pinned_at": pin.created_at.isoformat(),
        "pinned_by": pin.pinned_by,
        "message": message_payload(message, author, db),
    } for pin, message, author in rows]


@app.post("/api/messages/{message_id}/pin")
def pin_channel_message(message_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    membership = require_channel_permission(db, channel, user.id, "view_channel")
    if message.author_id != user.id and not channel_permission_allowed(db, channel, membership, user.id, "manage_messages"):
        raise HTTPException(status_code=403, detail="Нужно право «Управлять сообщениями», чтобы закреплять чужие сообщения")
    if message.author_id == user.id and not is_server_staff(membership) and not load_server_advanced_settings(db, channel.community_id)["allow_member_pinning"]:
        raise HTTPException(status_code=403, detail="Закрепление сообщений отключено настройками сервера")
    existing = db.scalar(select(MessagePin).where(MessagePin.message_id == message_id))
    if existing:
        return {"ok": True, "pinned": True}
    db.add(MessagePin(message_id=message_id, channel_id=channel.id, pinned_by=user.id))
    db.commit()
    return {"ok": True, "pinned": True}


@app.delete("/api/messages/{message_id}/pin")
def unpin_channel_message(message_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    membership = require_channel_permission(db, channel, user.id, "view_channel")
    pin = db.scalar(select(MessagePin).where(MessagePin.message_id == message_id))
    if not pin:
        return {"ok": True, "pinned": False}
    if pin.pinned_by != user.id and not channel_permission_allowed(db, channel, membership, user.id, "manage_messages"):
        raise HTTPException(status_code=403, detail="Нужно право «Управлять сообщениями», чтобы снять чужое закрепление")
    db.delete(pin)
    db.commit()
    return {"ok": True, "pinned": False}


@app.get("/api/me/saved-messages")
def list_saved_messages(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.execute(
        select(SavedMessage, Message, User, Channel, Community)
        .join(Message, Message.id == SavedMessage.message_id)
        .join(User, User.id == Message.author_id)
        .join(Channel, Channel.id == Message.channel_id)
        .join(Community, Community.id == Channel.community_id)
        .join(Membership, Membership.community_id == Community.id)
        .where(SavedMessage.user_id == user.id, Membership.user_id == user.id)
        .order_by(desc(SavedMessage.created_at))
        .limit(200)
    ).all()
    rows = [(saved, message, author, channel, community) for saved, message, author, channel, community in rows
            if channel_permission_allowed(db, channel, membership_for(db, community.id, user.id), user.id, "view_channel")]
    return [{
        "saved_at": saved.created_at.isoformat(),
        "server_id": community.id, "server_name": community.name,
        "channel_id": channel.id, "channel_name": channel.name,
        "message": message_payload(message, author, db),
    } for saved, message, author, channel, community in rows]


@app.post("/api/messages/{message_id}/save")
def save_message(message_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "read_history")
    if not db.scalar(select(SavedMessage.id).where(
        SavedMessage.user_id == user.id, SavedMessage.message_id == message_id
    )):
        db.add(SavedMessage(user_id=user.id, message_id=message_id))
        db.commit()
    return {"ok": True, "saved": True}


@app.delete("/api/messages/{message_id}/save")
def unsave_message(message_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    saved = db.scalar(select(SavedMessage).where(
        SavedMessage.user_id == user.id, SavedMessage.message_id == message_id
    ))
    if saved:
        db.delete(saved)
        db.commit()
    return {"ok": True, "saved": False}


@app.post("/api/messages/{message_id}/thread")
def create_message_thread(message_id: int, body: ThreadBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "send_messages")
    require_server_member_feature(db, channel.community_id, user.id, "allow_member_threads", "Создание веток отключено настройками сервера")
    thread = db.scalar(select(MessageThread).where(MessageThread.parent_message_id == message_id))
    if thread:
        return {"id": thread.id, "title": thread.title, "created": False}
    thread = MessageThread(
        channel_id=channel.id, parent_message_id=message_id,
        title=body.title.strip(), created_by=user.id,
    )
    db.add(thread)
    db.commit()
    db.refresh(thread)
    return {"id": thread.id, "title": thread.title, "created": True}


@app.get("/api/threads/{thread_id}")
def get_message_thread(thread_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    thread = db.get(MessageThread, thread_id)
    if not thread:
        raise HTTPException(status_code=404, detail="Ветка не найдена")
    channel = db.get(Channel, thread.channel_id)
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "read_history")
    parent = db.get(Message, thread.parent_message_id)
    parent_author = db.get(User, parent.author_id) if parent else None
    rows = db.execute(
        select(ThreadReply, User).join(User, User.id == ThreadReply.author_id)
        .where(ThreadReply.thread_id == thread_id).order_by(ThreadReply.created_at).limit(200)
    ).all()
    return {
        "id": thread.id, "title": thread.title, "archived": thread.archived,
        "parent": message_payload(parent, parent_author, db) if parent and parent_author else None,
        "replies": [{
            "id": reply.id, "content": reply.content,
            "created_at": reply.created_at.isoformat(), "author": user_payload(author, db),
        } for reply, author in rows],
    }


@app.post("/api/threads/{thread_id}/messages")
def send_thread_reply(thread_id: int, body: ThreadReplyBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    thread = db.get(MessageThread, thread_id)
    if not thread:
        raise HTTPException(status_code=404, detail="Ветка не найдена")
    channel = db.get(Channel, thread.channel_id)
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "send_messages")
    if thread.archived:
        raise HTTPException(status_code=403, detail="Ветка закрыта")
    content = body.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Пустой ответ")
    enforce_server_message_policy(db, channel, user, content)
    reply = ThreadReply(thread_id=thread_id, author_id=user.id, content=content)
    db.add(reply)
    db.commit()
    db.refresh(reply)
    parent = db.get(Message, thread.parent_message_id)
    if parent and parent.author_id != user.id:
        notify_user(db, parent.author_id, "thread_reply", "Новый ответ в ветке", content[:160], f"/?server={channel.community_id}&channel={channel.id}")
        db.commit()
    return {"id": reply.id, "content": reply.content, "created_at": reply.created_at.isoformat(), "author": user_payload(user, db)}


@app.patch("/api/threads/{thread_id}")
def update_message_thread(thread_id: int, archived: bool = Query(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    thread = db.get(MessageThread, thread_id)
    if not thread:
        raise HTTPException(status_code=404, detail="Ветка не найдена")
    channel = db.get(Channel, thread.channel_id)
    membership = require_channel_permission(db, channel, user.id, "view_channel")
    if thread.created_by != user.id and not channel_permission_allowed(db, channel, membership, user.id, "manage_messages"):
        raise HTTPException(status_code=403, detail="Закрыть ветку может её автор или администратор")
    thread.archived = archived
    db.commit()
    return {"ok": True, "archived": archived}


@app.post("/api/channels/{channel_id}/polls")
async def create_channel_poll(channel_id: int, body: PollBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "send_messages")
    if is_user_timed_out(db, channel.community_id, user.id):
        raise HTTPException(status_code=403, detail="Тебе временно запрещено отправлять сообщения")
    require_server_member_feature(db, channel.community_id, user.id, "allow_member_polls", "Создание опросов отключено настройками сервера")
    question = body.question.strip()
    options = [item.strip()[:100] for item in body.options if item.strip()]
    if len(options) < 2 or len(set(options)) != len(options):
        raise HTTPException(status_code=400, detail="Добавь от двух разных вариантов ответа")
    text_message = Message(channel_id=channel_id, author_id=user.id, content="▥ ОПРОС: " + question)
    db.add(text_message)
    db.flush()
    expires = datetime.now(timezone.utc) + timedelta(hours=body.duration_hours)
    poll = Poll(
        channel_id=channel_id, message_id=text_message.id, created_by=user.id,
        question=question, multiple_choice=body.multiple_choice, expires_at=expires,
    )
    db.add(poll)
    db.flush()
    for index, option in enumerate(options):
        db.add(PollOption(poll_id=poll.id, text=option, position=index))
    db.commit()
    db.refresh(text_message)
    payload = message_payload(text_message, user, db)
    for client in list(channel_sockets.get(channel_id, set())):
        try:
            await client.send_json({"type": "message", "message": payload})
        except Exception:
            channel_sockets.get(channel_id, set()).discard(client)
    return {"message": payload, "poll": poll_payload(db, poll, user.id)}


@app.get("/api/messages/{message_id}/poll")
def get_message_poll(message_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    message = db.get(Message, message_id)
    if not message:
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    channel = db.get(Channel, message.channel_id)
    require_channel_permission(db, channel, user.id, "view_channel")
    poll = db.scalar(select(Poll).where(Poll.message_id == message_id))
    if not poll:
        raise HTTPException(status_code=404, detail="Опрос не найден")
    return poll_payload(db, poll, user.id)


@app.post("/api/polls/{poll_id}/vote")
def vote_in_poll(poll_id: int, body: PollVoteBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    poll = db.get(Poll, poll_id)
    if not poll:
        raise HTTPException(status_code=404, detail="Опрос не найден")
    channel = db.get(Channel, poll.channel_id)
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "send_messages")
    poll_expiry = poll.expires_at
    if poll_expiry and poll_expiry.tzinfo is None:
        poll_expiry = poll_expiry.replace(tzinfo=timezone.utc)
    if poll_expiry and poll_expiry <= datetime.now(timezone.utc):
        raise HTTPException(status_code=403, detail="Опрос уже завершён")
    selected = list(set(body.option_ids))
    valid = db.scalars(select(PollOption.id).where(
        PollOption.poll_id == poll_id, PollOption.id.in_(selected)
    )).all()
    if len(valid) != len(selected):
        raise HTTPException(status_code=400, detail="Вариант ответа не найден")
    if not poll.multiple_choice and len(selected) != 1:
        raise HTTPException(status_code=400, detail="Можно выбрать только один вариант")
    if not poll.multiple_choice:
        db.query(PollVote).filter(PollVote.poll_id == poll_id, PollVote.user_id == user.id).delete()
    else:
        for option_id in selected:
            old = db.scalar(select(PollVote).where(
                PollVote.poll_id == poll_id, PollVote.option_id == option_id, PollVote.user_id == user.id
            ))
            if old:
                db.delete(old)
            else:
                db.add(PollVote(poll_id=poll_id, option_id=option_id, user_id=user.id))
        db.commit()
        return poll_payload(db, poll, user.id)
    for option_id in selected:
        db.add(PollVote(poll_id=poll_id, option_id=option_id, user_id=user.id))
    db.commit()
    return poll_payload(db, poll, user.id)


@app.get("/api/servers/{community_id}/bans")
def get_server_bans(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    actor = membership_for(db, community_id, user.id)
    if actor.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Бан-лист доступен владельцу и администраторам")
    rows = db.execute(
        select(ServerBan, User).join(User, User.id == ServerBan.user_id)
        .where(ServerBan.community_id == community_id)
        .order_by(desc(ServerBan.created_at)).limit(200)
    ).all()
    return [{
        "user": user_payload(person, db), "reason": ban.reason,
        "created_at": ban.created_at.isoformat(),
        "expires_at": ban.expires_at.isoformat() if ban.expires_at else None,
    } for ban, person in rows]


@app.get("/api/servers/{community_id}/moderation")
def get_moderation_log(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership) and membership.role != "moderator":
        raise HTTPException(status_code=403, detail="Журнал модерации доступен модераторам")
    rows = db.execute(
        select(ServerModerationAction, User)
        .join(User, User.id == ServerModerationAction.target_user_id)
        .where(ServerModerationAction.community_id == community_id)
        .order_by(desc(ServerModerationAction.created_at)).limit(200)
    ).all()
    actor_ids = {action.actor_id for action, _ in rows}
    actors = {item.id: item for item in db.scalars(select(User).where(User.id.in_(actor_ids))).all()} if actor_ids else {}
    return [{
        "id": action.id, "action": action.action, "reason": action.reason,
        "created_at": action.created_at.isoformat(),
        "expires_at": action.expires_at.isoformat() if action.expires_at else None,
        "target": user_payload(target, db),
        "actor": user_payload(actors[action.actor_id], db) if action.actor_id in actors else None,
    } for action, target in rows]


@app.post("/api/servers/{community_id}/members/{target_user_id}/moderation")
def moderate_server_member(community_id: int, target_user_id: int, body: ModerationBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    action = body.action
    if action == "timeout" and body.duration_hours < 1:
        raise HTTPException(status_code=400, detail="Тайм-аут должен длиться не менее одного часа")
    if action == "unban":
        actor = membership_for(db, community_id, user.id)
        if actor.role not in ("owner", "admin"):
            raise HTTPException(status_code=403, detail="Разбанивать могут владелец и администраторы")
        ban = db.scalar(select(ServerBan).where(
            ServerBan.community_id == community_id, ServerBan.user_id == target_user_id
        ))
        if ban:
            db.delete(ban)
        db.add(ServerModerationAction(
            community_id=community_id, actor_id=user.id, target_user_id=target_user_id,
            action="unban", reason=body.reason.strip(),
        ))
        db.commit()
        return {"ok": True, "action": action}
    if action == "ban":
        actor, target = require_moderator(db, community_id, user.id, target_user_id)
        expires = datetime.now(timezone.utc) + timedelta(hours=body.duration_hours) if body.duration_hours else None
        ban = db.scalar(select(ServerBan).where(
            ServerBan.community_id == community_id, ServerBan.user_id == target_user_id
        ))
        if ban is None:
            ban = ServerBan(community_id=community_id, user_id=target_user_id, reason=body.reason.strip(), expires_at=expires)
            db.add(ban)
        else:
            ban.reason = body.reason.strip()
            ban.expires_at = expires
        db.query(Membership).filter(
            Membership.community_id == community_id, Membership.user_id == target_user_id
        ).delete()
        db.add(ServerModerationAction(
            community_id=community_id, actor_id=user.id, target_user_id=target_user_id,
            action="ban", reason=body.reason.strip(), expires_at=expires,
        ))
        notify_user(db, target_user_id, "moderation", "Блокировка на сервере", body.reason.strip() or "Тебя заблокировали на сервере", "")
        db.commit()
        return {"ok": True, "action": action, "expires_at": expires.isoformat() if expires else None}
    actor, target = require_moderator(db, community_id, user.id, target_user_id)
    if action == "kick":
        db.delete(target)
        db.add(ServerModerationAction(
            community_id=community_id, actor_id=user.id, target_user_id=target_user_id,
            action="kick", reason=body.reason.strip(),
        ))
    else:
        expires = datetime.now(timezone.utc) + timedelta(hours=body.duration_hours) if action == "timeout" else None
        db.add(ServerModerationAction(
            community_id=community_id, actor_id=user.id, target_user_id=target_user_id,
            action=action, reason=body.reason.strip(), expires_at=expires,
        ))
        notify_user(db, target_user_id, "moderation", "Действие модерации", body.reason.strip() or action, "")
    db.commit()
    return {"ok": True, "action": action, "expires_at": expires.isoformat() if action == "timeout" else None}


@app.patch("/api/servers/{community_id}/members/{target_user_id}/nickname")
def set_server_nickname(community_id: int, target_user_id: int, body: NicknameBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    actor = membership_for(db, community_id, user.id)
    target = db.scalar(select(Membership).where(
        Membership.community_id == community_id, Membership.user_id == target_user_id
    ))
    if not target:
        raise HTTPException(status_code=404, detail="Участник не найден")
    if user.id != target_user_id and not can_manage(actor):
        raise HTTPException(status_code=403, detail="Менять чужие серверные имена могут администраторы")
    if user.id == target_user_id and not is_server_staff(actor) and not load_server_advanced_settings(db, community_id)["allow_member_nicknames"]:
        raise HTTPException(status_code=403, detail="Самостоятельная смена серверного имени отключена")
    if user.id == target_user_id and target.role == "owner":
        pass
    nickname = body.nickname.strip()
    entry = db.scalar(select(ServerNickname).where(
        ServerNickname.community_id == community_id, ServerNickname.user_id == target_user_id
    ))
    if not nickname:
        if entry:
            db.delete(entry)
    elif entry:
        entry.nickname = nickname
    else:
        db.add(ServerNickname(community_id=community_id, user_id=target_user_id, nickname=nickname))
    db.commit()
    return {"ok": True, "nickname": nickname or None}


@app.get("/api/discovery/servers")
def discover_servers(
    q: str = Query(default="", max_length=60),
    category: str = Query(default=""),
    limit: int = Query(default=30, ge=1, le=60),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    allowed_categories = {"community", "gaming", "creators", "study", "support", "other"}
    if category and category not in allowed_categories:
        raise HTTPException(status_code=422, detail="Неизвестная категория каталога")
    query = q.strip().casefold()
    now_epoch = int(datetime.now(timezone.utc).timestamp())
    communities = db.scalars(
        select(Community).order_by(desc(Community.created_at)).limit(200)
    ).all()
    result = []
    for community in communities:
        advanced = load_server_advanced_settings(db, community.id)
        if not advanced["discoverable"]:
            continue
        server_category = advanced["discovery_category"]
        if category and server_category != category:
            continue
        searchable = (community.name + " " + (community.description or "")).casefold()
        if query and query not in searchable:
            continue
        member_count = db.scalar(
            select(func.count(Membership.id)).where(Membership.community_id == community.id)
        ) or 0
        online_count = db.scalar(
            select(func.count(UserPresence.user_id))
            .join(Membership, Membership.user_id == UserPresence.user_id)
            .where(
                Membership.community_id == community.id,
                UserPresence.last_seen >= now_epoch - 180,
            )
        ) or 0
        settings = db.get(CommunitySettings, community.id)
        channels = db.scalars(
            select(Channel).where(Channel.community_id == community.id).order_by(Channel.id).limit(4)
        ).all()
        is_member = db.scalar(
            select(Membership.id).where(
                Membership.community_id == community.id,
                Membership.user_id == user.id,
            )
        ) is not None
        result.append({
            "id": community.id,
            "name": community.name,
            "description": community.description or "",
            "invite_code": community.invite_code,
            "category": server_category,
            "member_count": int(member_count),
            "online_count": int(online_count),
            "is_member": is_member,
            "icon_url": f"/api/attachments/{settings.icon_attachment_id}" if settings and settings.icon_attachment_id else None,
            "channels": [{"name": item.name, "type": item.channel_type} for item in channels],
            "created_at": community.created_at.isoformat(),
        })
    result.sort(key=lambda item: (item["member_count"], item["created_at"]), reverse=True)
    return result[:limit]


@app.get("/api/servers/{community_id}/webhooks")
def list_server_webhooks(
    community_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Вебхуками могут управлять только владелец и администраторы")
    rows = db.scalars(
        select(CommunityWebhook)
        .where(CommunityWebhook.community_id == community_id)
        .order_by(CommunityWebhook.created_at.desc())
    ).all()
    result = []
    for item in rows:
        channel = db.get(Channel, item.channel_id)
        result.append({
            "id": item.id,
            "name": item.name,
            "channel_id": item.channel_id,
            "channel_name": channel.name if channel else "Удалённый канал",
            "created_at": item.created_at.isoformat(),
            "last_used_at": item.last_used_at.isoformat() if item.last_used_at else None,
        })
    return result


@app.post("/api/servers/{community_id}/webhooks")
def create_server_webhook(
    community_id: int,
    body: WebhookCreateBody,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Создавать вебхуки могут только владелец и администраторы")
    channel = db.get(Channel, body.channel_id)
    if not channel or channel.community_id != community_id or channel.channel_type != "text":
        raise HTTPException(status_code=422, detail="Выбери текстовый канал этого сервера")
    count = db.scalar(
        select(func.count(CommunityWebhook.id)).where(CommunityWebhook.community_id == community_id)
    ) or 0
    if count >= 10:
        raise HTTPException(status_code=400, detail="На одном сервере можно создать не более 10 вебхуков")
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Укажи название вебхука")
    token = secrets.token_urlsafe(32)
    webhook = CommunityWebhook(
        community_id=community_id,
        channel_id=channel.id,
        creator_id=user.id,
        name=name,
        token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
    )
    db.add(webhook)
    db.commit()
    db.refresh(webhook)
    return {
        "id": webhook.id,
        "name": webhook.name,
        "channel_id": webhook.channel_id,
        "token": token,
        "execute_path": f"/api/webhooks/{webhook.id}/{token}",
    }


@app.post("/api/webhooks/{webhook_id}/rotate")
def rotate_server_webhook(
    webhook_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    webhook = db.get(CommunityWebhook, webhook_id)
    if not webhook:
        raise HTTPException(status_code=404, detail="Вебхук не найден")
    membership = membership_for(db, webhook.community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Управлять вебхуком могут только владелец и администраторы")
    token = secrets.token_urlsafe(32)
    webhook.token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    db.commit()
    return {
        "id": webhook.id,
        "name": webhook.name,
        "token": token,
        "execute_path": f"/api/webhooks/{webhook.id}/{token}",
    }


@app.delete("/api/webhooks/{webhook_id}")
def delete_server_webhook(
    webhook_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    webhook = db.get(CommunityWebhook, webhook_id)
    if not webhook:
        raise HTTPException(status_code=404, detail="Вебхук не найден")
    membership = membership_for(db, webhook.community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Удалять вебхуки могут только владелец и администраторы")
    db.delete(webhook)
    db.commit()
    return {"ok": True}


@app.post("/api/webhooks/{webhook_id}/{token}")
async def execute_server_webhook(
    webhook_id: int,
    token: str,
    body: WebhookExecuteBody,
    db: Session = Depends(get_db),
):
    webhook = db.get(CommunityWebhook, webhook_id)
    if not webhook:
        raise HTTPException(status_code=404, detail="Вебхук не найден")
    supplied_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(webhook.token_hash, supplied_hash):
        raise HTTPException(status_code=401, detail="Неверный секрет вебхука")
    channel = db.get(Channel, webhook.channel_id)
    author = db.get(User, webhook.creator_id)
    if not channel or not author:
        raise HTTPException(status_code=410, detail="Канал или создатель вебхука больше недоступен")
    membership = db.scalar(
        select(Membership).where(
            Membership.community_id == webhook.community_id,
            Membership.user_id == author.id,
        )
    )
    if not membership:
        raise HTTPException(status_code=403, detail="Создатель вебхука больше не состоит на сервере")
    content = body.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Пустое сообщение")
    require_channel_permission(db, channel, author.id, "view_channel")
    require_channel_permission(db, channel, author.id, "send_messages", "У создателя вебхука нет права отправлять сообщения в этот канал")
    if is_user_timed_out(db, webhook.community_id, author.id):
        raise HTTPException(status_code=403, detail="Создатель вебхука временно не может отправлять сообщения")
    enforce_server_message_policy(db, channel, author, content)
    message = Message(channel_id=channel.id, author_id=author.id, content=content)
    db.add(message)
    db.flush()
    db.add(WebhookMessageMeta(message_id=message.id, webhook_id=webhook.id, username=webhook.name))
    webhook.last_used_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(message)
    payload = message_payload(message, author, db)
    for client in list(channel_sockets.get(channel.id, set())):
        try:
            await client.send_json({"type": "message", "message": payload})
        except Exception:
            channel_sockets.get(channel.id, set()).discard(client)
    return payload


@app.get("/api/servers/{community_id}/insights")
def server_insights(
    community_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    membership = membership_for(db, community_id, user.id)
    if not can_manage(membership):
        raise HTTPException(status_code=403, detail="Статистика доступна владельцу и администраторам сервера")
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_start = today_start - timedelta(days=6)
    day_start_24h = now - timedelta(hours=24)

    member_count = db.scalar(
        select(func.count(Membership.id)).where(Membership.community_id == community_id)
    ) or 0
    new_members_7d = db.scalar(
        select(func.count(Membership.id)).where(
            Membership.community_id == community_id,
            Membership.joined_at >= week_start,
        )
    ) or 0
    messages_24h = db.scalar(
        select(func.count(Message.id))
        .join(Channel, Channel.id == Message.channel_id)
        .where(Channel.community_id == community_id, Message.created_at >= day_start_24h)
    ) or 0
    messages_7d = db.scalar(
        select(func.count(Message.id))
        .join(Channel, Channel.id == Message.channel_id)
        .where(Channel.community_id == community_id, Message.created_at >= week_start)
    ) or 0
    active_users_7d = db.scalar(
        select(func.count(func.distinct(Message.author_id)))
        .join(Channel, Channel.id == Message.channel_id)
        .where(Channel.community_id == community_id, Message.created_at >= week_start)
    ) or 0

    daily_messages = []
    for offset in range(6, -1, -1):
        day_start = today_start - timedelta(days=offset)
        day_end = day_start + timedelta(days=1)
        count = db.scalar(
            select(func.count(Message.id))
            .join(Channel, Channel.id == Message.channel_id)
            .where(
                Channel.community_id == community_id,
                Message.created_at >= day_start,
                Message.created_at < day_end,
            )
        ) or 0
        daily_messages.append({"date": day_start.date().isoformat(), "count": int(count)})

    channel_rows = db.execute(
        select(Channel.name, func.count(Message.id).label("message_count"))
        .outerjoin(Message, Message.channel_id == Channel.id)
        .where(
            Channel.community_id == community_id,
            or_(Message.id.is_(None), Message.created_at >= week_start),
        )
        .group_by(Channel.id, Channel.name)
        .order_by(desc(func.count(Message.id)))
        .limit(5)
    ).all()

    return {
        "as_of": now.isoformat(),
        "members": int(member_count),
        "new_members_7d": int(new_members_7d),
        "messages_24h": int(messages_24h),
        "messages_7d": int(messages_7d),
        "active_users_7d": int(active_users_7d),
        "daily_messages": daily_messages,
        "top_channels": [
            {"name": name, "messages_7d": int(message_count)}
            for name, message_count in channel_rows
        ],
    }


@app.get("/api/servers/{community_id}/events")
def list_server_events(community_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership_for(db, community_id, user.id)
    events = db.scalars(select(ScheduledEvent).where(
        ScheduledEvent.community_id == community_id
    ).order_by(ScheduledEvent.starts_at).limit(100)).all()
    result = []
    for event in events:
        rsvps = db.scalars(select(EventRSVP).where(EventRSVP.event_id == event.id)).all()
        mine = next((item.status for item in rsvps if item.user_id == user.id), None)
        result.append({
            "id": event.id, "title": event.title, "description": event.description,
            "starts_at": event.starts_at.isoformat(), "location": event.location,
            "going": sum(item.status == "going" for item in rsvps),
            "interested": sum(item.status == "interested" for item in rsvps),
            "my_status": mine,
        })
    return result


@app.post("/api/servers/{community_id}/events")
def create_server_event(community_id: int, body: ScheduledEventBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    membership = membership_for(db, community_id, user.id)
    if membership.role not in ("owner", "admin", "moderator") and not load_server_advanced_settings(db, community_id)["allow_member_events"]:
        raise HTTPException(status_code=403, detail="Создание событий участниками отключено настройками сервера")
    starts_at = body.starts_at
    if starts_at.tzinfo is None:
        starts_at = starts_at.replace(tzinfo=timezone.utc)
    if starts_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Выбери время в будущем")
    event = ScheduledEvent(
        community_id=community_id, creator_id=user.id,
        title=body.title.strip(), description=body.description.strip(),
        starts_at=starts_at, location=body.location.strip(),
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return {"id": event.id, "title": event.title, "description": event.description, "starts_at": event.starts_at.isoformat(), "location": event.location, "going": 0, "interested": 0, "my_status": None}


@app.post("/api/events/{event_id}/rsvp")
def rsvp_server_event(event_id: int, body: EventRSVPBody, db: Session = Depends(get_db), user: User = Depends(current_user)):
    event = db.get(ScheduledEvent, event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Событие не найдено")
    membership_for(db, event.community_id, user.id)
    rsvp = db.scalar(select(EventRSVP).where(EventRSVP.event_id == event_id, EventRSVP.user_id == user.id))
    if body.status == "not_interested":
        if rsvp:
            db.delete(rsvp)
    elif rsvp:
        rsvp.status = body.status
    else:
        db.add(EventRSVP(event_id=event_id, user_id=user.id, status=body.status))
    db.commit()
    return {"ok": True, "status": body.status}


@app.get("/api/me/blocks")
def list_blocked_users(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.execute(select(UserBlock, User).join(User, User.id == UserBlock.blocked_id).where(
        UserBlock.blocker_id == user.id
    )).all()
    return [user_payload(person, db) for _, person in rows]


@app.post("/api/users/{target_user_id}/block")
def block_user(target_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if target_user_id == user.id or not db.get(User, target_user_id):
        raise HTTPException(status_code=400, detail="Нельзя заблокировать этого пользователя")
    if not db.scalar(select(UserBlock.id).where(UserBlock.blocker_id == user.id, UserBlock.blocked_id == target_user_id)):
        db.add(UserBlock(blocker_id=user.id, blocked_id=target_user_id))
    friendship = db.scalar(select(FriendRequest).where(or_(
        (FriendRequest.sender_id == user.id) & (FriendRequest.recipient_id == target_user_id),
        (FriendRequest.sender_id == target_user_id) & (FriendRequest.recipient_id == user.id),
    )))
    if friendship:
        db.delete(friendship)
    db.commit()
    return {"ok": True, "blocked": True}


@app.delete("/api/users/{target_user_id}/block")
def unblock_user(target_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    block = db.scalar(select(UserBlock).where(UserBlock.blocker_id == user.id, UserBlock.blocked_id == target_user_id))
    if block:
        db.delete(block)
        db.commit()
    return {"ok": True, "blocked": False}


@app.get("/api/notifications")
def list_notifications(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(select(Notification).where(Notification.user_id == user.id).order_by(desc(Notification.created_at)).limit(100)).all()
    return [{
        "id": item.id, "kind": item.kind, "title": item.title, "body": item.body,
        "target": item.target, "is_read": item.is_read, "created_at": item.created_at.isoformat(),
    } for item in rows]


@app.post("/api/notifications/{notification_id}/read")
def read_notification(notification_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    item = db.scalar(select(Notification).where(Notification.id == notification_id, Notification.user_id == user.id))
    if not item:
        raise HTTPException(status_code=404, detail="Уведомление не найдено")
    item.is_read = True
    db.commit()
    return {"ok": True}


@app.post("/api/notifications/read-all")
def read_all_notifications(db: Session = Depends(get_db), user: User = Depends(current_user)):
    db.query(Notification).filter(Notification.user_id == user.id, Notification.is_read.is_(False)).update({"is_read": True})
    db.commit()
    return {"ok": True}


@app.get("/api/me/unread")
def unread_channels(db: Session = Depends(get_db), user: User = Depends(current_user)):
    channels = db.execute(
        select(Channel, Membership.community_id)
        .join(Membership, Membership.community_id == Channel.community_id)
        .where(Membership.user_id == user.id, Channel.channel_type == "text")
    ).all()
    result = []
    for channel, community_id in channels:
        membership = membership_for(db, community_id, user.id)
        if not channel_permission_allowed(db, channel, membership, user.id, "view_channel"):
            continue
        latest = db.scalar(select(Message.id).where(Message.channel_id == channel.id).order_by(desc(Message.id)).limit(1)) or 0
        state = db.scalar(select(ChannelReadState).where(ChannelReadState.channel_id == channel.id, ChannelReadState.user_id == user.id))
        read_id = state.last_read_message_id if state else 0
        if latest > read_id:
            result.append({"channel_id": channel.id, "server_id": community_id, "last_message_id": latest})
    return result


@app.post("/api/channels/{channel_id}/read")
def mark_channel_read(channel_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    channel = db.get(Channel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Канал не найден")
    require_channel_permission(db, channel, user.id, "view_channel")
    latest = db.scalar(select(Message.id).where(Message.channel_id == channel_id).order_by(desc(Message.id)).limit(1)) or 0
    state = db.scalar(select(ChannelReadState).where(ChannelReadState.channel_id == channel_id, ChannelReadState.user_id == user.id))
    if state is None:
        state = ChannelReadState(channel_id=channel_id, user_id=user.id, last_read_message_id=latest)
        db.add(state)
    else:
        state.last_read_message_id = max(state.last_read_message_id, latest)
        state.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"ok": True, "last_read_message_id": latest}


@app.patch("/api/presence/status")
def update_presence_status(payload: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    status = str(payload.get("status", "")).strip().lower()
    allowed_statuses = {"online", "idle", "dnd", "invisible"}
    if status not in allowed_statuses:
        raise HTTPException(status_code=400, detail="Неизвестный статус")
    now = int(datetime.now(timezone.utc).timestamp())
    presence = db.get(UserPresence, user.id)
    if presence is None:
        presence = UserPresence(user_id=user.id, last_seen=now, presence_status=status)
        db.add(presence)
    else:
        presence.last_seen = now
        presence.presence_status = status
    db.commit()
    return {"ok": True, "last_seen": now, "presence_status": presence.presence_status}


@app.post("/api/presence/heartbeat")
def presence_heartbeat(db: Session = Depends(get_db), user: User = Depends(current_user)):
    now = int(datetime.now(timezone.utc).timestamp())
    presence = db.get(UserPresence, user.id)
    if presence is None:
        presence = UserPresence(user_id=user.id, last_seen=now, presence_status="online")
        db.add(presence)
    else:
        presence.last_seen = now
    db.commit()
    return {"ok": True, "last_seen": now, "presence_status": presence.presence_status}


@app.get("/api/presence/friends")
def online_friends(db: Session = Depends(get_db), user: User = Depends(current_user)):
    outgoing = db.scalars(select(FriendRequest.recipient_id).where(
        FriendRequest.sender_id == user.id, FriendRequest.status == "accepted"
    )).all()
    incoming = db.scalars(select(FriendRequest.sender_id).where(
        FriendRequest.recipient_id == user.id, FriendRequest.status == "accepted"
    )).all()
    friend_ids = list(set(outgoing + incoming))
    if not friend_ids:
        return []
    cutoff = int(datetime.now(timezone.utc).timestamp()) - 180
    rows = db.execute(
        select(User, UserPresence)
        .join(UserPresence, UserPresence.user_id == User.id)
        .where(User.id.in_(friend_ids), UserPresence.last_seen >= cutoff, UserPresence.presence_status != "invisible")
        .order_by(desc(UserPresence.last_seen))
    ).all()
    return [{
        "user": user_payload(person, db),
        "last_seen": presence.last_seen,
        "presence_status": presence.presence_status,
        "activity": person.status or "В сети",
    } for person, presence in rows]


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
    unique_friends = {person.id: user_payload(person, db) for _, person in accepted}
    return {
        "friends": list(unique_friends.values()),
        "incoming": [{"request_id": req.id, "user": user_payload(person, db)} for req, person in incoming],
        "outgoing": [{"request_id": req.id, "user": user_payload(person, db)} for req, person in outgoing],
    }


@app.post("/api/friends/{target_user_id}/request")
def send_friend_request(target_user_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if target_user_id == user.id:
        raise HTTPException(status_code=400, detail="Нельзя добавить самого себя")
    target_user = db.get(User, target_user_id)
    if not target_user:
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
    if not get_user_account_settings(db, target_user_id).allow_friend_requests:
        raise HTTPException(status_code=403, detail="Этот пользователь отключил новые заявки в друзья")
    db.add(FriendRequest(sender_id=user.id, recipient_id=target_user_id))
    notify_user(db, target_user_id, "friend_request", "Новая заявка в друзья", f"@{user.username} хочет добавить тебя в друзья", "")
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
    require_channel_permission(db, channel, user.id, "view_channel")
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
    require_channel_permission(db, channel, user.id, "view_channel")
    require_channel_permission(db, channel, user.id, "add_reactions", "У тебя нет права добавлять реакции")
    require_server_member_feature(db, channel.community_id, user.id, "allow_member_reactions", "Реакции отключены настройками сервера")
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
    membership = require_channel_permission(db, channel, user.id, "view_channel")
    if message.author_id != user.id and not channel_permission_allowed(db, channel, membership, user.id, "manage_messages"):
        raise HTTPException(status_code=403, detail="Редактировать можно только свои сообщения")
    if message.author_id == user.id and not is_server_staff(membership) and not load_server_advanced_settings(db, channel.community_id)["allow_member_message_editing"]:
        raise HTTPException(status_code=403, detail="Редактирование сообщений отключено настройками сервера")
    message.content = body.content.strip()
    if not message.content:
        raise HTTPException(status_code=400, detail="Сообщение не может быть пустым")
    db.commit()
    db.refresh(message)
    payload = message_payload(message, db.get(User, message.author_id), db)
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
    membership = require_channel_permission(db, channel, user.id, "view_channel")
    if message.author_id != user.id and not channel_permission_allowed(db, channel, membership, user.id, "manage_messages"):
        raise HTTPException(status_code=403, detail="Удалять можно только свои сообщения")
    if message.author_id == user.id and not is_server_staff(membership) and not load_server_advanced_settings(db, channel.community_id)["allow_member_message_deleting"]:
        raise HTTPException(status_code=403, detail="Удаление своих сообщений отключено настройками сервера")
    message_id_value, channel_id_value = message.id, message.channel_id
    db.delete(message)
    db.commit()
    for client in list(channel_sockets.get(channel_id_value, set())):
        try:
            await client.send_json({"type": "message_deleted", "message_id": message_id_value})
        except Exception:
            channel_sockets.get(channel_id_value, set()).discard(client)
    return {"ok": True}


@app.websocket("/ws/dms/{other_user_id}")
async def direct_message_socket(websocket: WebSocket, other_user_id: int, token: str = Query(...)):
    try:
        user_id = token_user_id(token)
        if user_id == other_user_id:
            await websocket.close(code=4403)
            return
        with SessionLocal() as db:
            user = db.get(User, user_id)
            other = db.get(User, other_user_id)
            if not user or not other or blocked_either_way(db, user_id, other_user_id):
                await websocket.close(code=4403)
                return
            display_name = user.display_name
    except Exception:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    pair = tuple(sorted((user_id, other_user_id)))
    clients = dm_sockets.setdefault(pair, set())
    clients.add(websocket)
    dm_socket_users[websocket] = user_id
    try:
        await websocket.send_json({"type": "ready"})
        while True:
            data = await websocket.receive_json()
            packet_type = data.get("type")
            if packet_type == "ping":
                await websocket.send_json({"type": "pong"})
            elif packet_type == "typing":
                packet = {"type": "typing", "user_id": user_id, "display_name": display_name}
                for client in list(clients):
                    if client is websocket or dm_socket_users.get(client) != other_user_id:
                        continue
                    try:
                        await client.send_json(packet)
                    except Exception:
                        clients.discard(client)
                        dm_socket_users.pop(client, None)
    except WebSocketDisconnect:
        pass
    except Exception:
        try:
            await websocket.close(code=1011)
        except Exception:
            pass
    finally:
        clients.discard(websocket)
        dm_socket_users.pop(websocket, None)
        if not clients:
            dm_sockets.pop(pair, None)


@app.websocket("/ws/dm-groups/{group_id}")
async def dm_group_socket(websocket: WebSocket, group_id: int, token: str = Query(...)):
    try:
        user_id = token_user_id(token)
        with SessionLocal() as db:
            group = db.get(DMGroup, group_id)
            member = db.get(DMGroupMember, (group_id, user_id))
            user = db.get(User, user_id)
            if not group or not member or not user:
                await websocket.close(code=4403)
                return
            display_name = user.display_name
    except Exception:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    clients = dm_group_sockets.setdefault(group_id, set())
    clients.add(websocket)
    dm_group_socket_users[websocket] = user_id
    try:
        await websocket.send_json({"type": "ready"})
        while True:
            data = await websocket.receive_json()
            packet_type = data.get("type")
            if packet_type == "ping":
                await websocket.send_json({"type": "pong"})
            elif packet_type == "typing":
                packet = {"type": "typing", "user_id": user_id, "display_name": display_name}
                for client in list(clients):
                    if client is websocket:
                        continue
                    try:
                        await client.send_json(packet)
                    except Exception:
                        clients.discard(client)
                        dm_group_socket_users.pop(client, None)
    except WebSocketDisconnect:
        pass
    except Exception:
        try:
            await websocket.close(code=1011)
        except Exception:
            pass
    finally:
        clients.discard(websocket)
        dm_group_socket_users.pop(websocket, None)
        if not clients:
            dm_group_sockets.pop(group_id, None)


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
            channel_visible = bool(channel and membership and channel_permission_allowed(db, channel, membership, user_id, "view_channel"))
            channel_type = channel.channel_type if channel else ""
            display_name = user.display_name if user else ""
        if not channel or not membership or not user or not channel_visible:
            await websocket.close(code=4403)
            return
    except Exception:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    clients = channel_sockets.setdefault(channel_id, set())
    clients.add(websocket)
    channel_socket_users[websocket] = user_id
    try:
        await websocket.send_json({"type": "ready"})
        while True:
            data = await websocket.receive_json()
            packet_type = data.get("type")
            if packet_type == "ping":
                await websocket.send_json({"type": "pong"})
            elif packet_type == "typing":
                packet = {"type": "typing", "user_id": user_id, "display_name": display_name}
                for client in list(clients):
                    if client is not websocket:
                        try:
                            await client.send_json(packet)
                        except Exception:
                            clients.discard(client)
                            channel_socket_users.pop(client, None)
            elif packet_type == "voice_join" and channel_type == "voice":
                participants = voice_room_users.setdefault(channel_id, set())
                existing_ids = sorted(participants - {user_id})
                with SessionLocal() as db:
                    people = db.scalars(select(User).where(User.id.in_(existing_ids))).all() if existing_ids else []
                    peer_payload = [{"id": person.id, "display_name": person.display_name} for person in people]
                await websocket.send_json({"type": "voice_peers", "users": peer_payload})
                if user_id not in participants:
                    participants.add(user_id)
                    joined_packet = {"type": "voice_peer_joined", "user_id": user_id, "display_name": display_name}
                    for client in list(clients):
                        if client is not websocket and channel_socket_users.get(client) in participants:
                            try:
                                await client.send_json(joined_packet)
                            except Exception:
                                clients.discard(client)
                                channel_socket_users.pop(client, None)
            elif packet_type == "voice_leave" and channel_type == "voice":
                participants = voice_room_users.get(channel_id, set())
                if user_id in participants:
                    participants.discard(user_id)
                    left_packet = {"type": "voice_peer_left", "user_id": user_id}
                    for client in list(clients):
                        if client is not websocket and channel_socket_users.get(client) in participants:
                            try:
                                await client.send_json(left_packet)
                            except Exception:
                                clients.discard(client)
                                channel_socket_users.pop(client, None)
                    if not participants:
                        voice_room_users.pop(channel_id, None)
            elif packet_type == "voice_signal" and channel_type == "voice":
                participants = voice_room_users.get(channel_id, set())
                target_user_id = data.get("target_user_id")
                signal = data.get("signal")
                if not isinstance(target_user_id, int) or target_user_id == user_id or target_user_id not in participants:
                    continue
                if not isinstance(signal, dict) or len(json.dumps(signal, ensure_ascii=False)) > 500_000:
                    continue
                signal_packet = {"type": "voice_signal", "from_user_id": user_id, "signal": signal}
                for client in list(clients):
                    if client is not websocket and channel_socket_users.get(client) == target_user_id:
                        try:
                            await client.send_json(signal_packet)
                        except Exception:
                            clients.discard(client)
                            channel_socket_users.pop(client, None)
    except WebSocketDisconnect:
        pass
    except Exception:
        try:
            await websocket.close(code=1011)
        except Exception:
            pass
    finally:
        clients.discard(websocket)
        channel_socket_users.pop(websocket, None)
        if channel_type == "voice":
            participants = voice_room_users.get(channel_id, set())
            if user_id in participants and not any(channel_socket_users.get(client) == user_id for client in clients):
                participants.discard(user_id)
                left_packet = {"type": "voice_peer_left", "user_id": user_id}
                for client in list(clients):
                    if channel_socket_users.get(client) in participants:
                        try:
                            await client.send_json(left_packet)
                        except Exception:
                            clients.discard(client)
                            channel_socket_users.pop(client, None)
                if not participants:
                    voice_room_users.pop(channel_id, None)


app.mount("/", StaticFiles(directory=str(ROOT / "static"), html=True), name="static")
