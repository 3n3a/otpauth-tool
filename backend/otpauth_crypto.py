"""
Decrypt and (re-)encrypt OTP Auth (iOS) ``.otpauthdb`` backup files.

This is a library-only port of the proven reference tools:

* decrypt direction -> CooperRS/decrypt-otpauth-files
* encrypt/re-archive direction -> Vascomax/andotp-otpauth-converter

The hard parts (NSKeyedArchiver/Unarchiver, RNCryptor's non-standard padding,
AES-CBC wrapping) are handled by ``bpylist2``, ``rncryptor`` and ``pycryptodome``.

Nothing here reads files, prompts, or logs: callers pass bytes/objects in and
get bytes/objects out, so secrets never have to touch disk.
"""

import base64
import hashlib
import plistlib
import time
from enum import Enum
from urllib.parse import quote

from Crypto.Cipher import AES
from rncryptor import RNCryptor

from bpylist2 import archiver  # type: ignore
from bpylist2.archive_types import timestamp


# --------------------------------------------------------------------------- #
# Enums
# --------------------------------------------------------------------------- #
class Type(Enum):
    Unknown = 0
    HOTP = 1
    TOTP = 2

    @property
    def uri_value(self):
        return {0: "unknown", 1: "hotp", 2: "totp"}[self.value]


class Algorithm(Enum):
    Unknown = 0
    SHA1 = 1  # also used for Unknown
    SHA256 = 2
    SHA512 = 3
    MD5 = 4

    @property
    def uri_value(self):
        return {0: "sha1", 1: "sha1", 2: "sha256", 3: "sha512", 4: "md5"}[self.value]


# Google Authenticator migration enum names -> our values.
_GA_DIGITS = {"SIX": 6, "SEVEN": 7, "EIGHT": 8, "DIGIT_COUNT_UNSPECIFIED": 6}


# --------------------------------------------------------------------------- #
# NSKeyedArchiver delegate classes
# --------------------------------------------------------------------------- #
class MutableString:
    """NS(Mutable)String decode delegate -> plain ``str``."""

    @staticmethod
    def decode_archive(archive):
        return archive.decode("NS.string")


class MutableData:
    """NS(Mutable)Data / NSData decode delegate -> ``bytes``."""

    @staticmethod
    def decode_archive(archive):
        return bytes(archive.decode("NS.data"))


class OTPFolder:
    def __init__(self, name, accounts, ID=None, lastModified=None):
        self.name = name
        self.accounts = accounts
        self.ID = ID
        self.lastModified = lastModified

    def __repr__(self):
        return f"<OTPFolder: {self.name} ({len(self.accounts or [])} accounts)>"

    @staticmethod
    def decode_archive(archive):
        return OTPFolder(
            archive.decode("name"),
            archive.decode("accounts"),
            archive.decode("ID"),
            archive.decode("lastModified"),
        )

    def encode_archive(self, archive):
        archive.encode("name", self.name)
        archive.encode("accounts", self.accounts)
        archive.encode("ID", self.ID)
        archive.encode("lastModified", self.lastModified)


class OTPAccount:
    def __init__(self, label, issuer, secret, type, algorithm, digits, counter,
                 period, refDate=None, hideInWidget=False, ID=None,
                 hideInMacWidget=False, lastModified=None, icon=None,
                 macWidgetIndex=-1, widgetIndex=None):
        self.label = label
        self.issuer = issuer
        self.secret = secret            # raw bytes
        self.type = type                # Type
        self.algorithm = algorithm      # Algorithm
        self.digits = digits            # int
        self.counter = counter
        self.period = period
        self.refDate = refDate
        self.hideInWidget = hideInWidget
        self.ID = ID
        self.hideInMacWidget = hideInMacWidget
        self.lastModified = lastModified
        self.icon = icon
        self.macWidgetIndex = macWidgetIndex
        self.widgetIndex = widgetIndex

    def __repr__(self):
        return f"<OTPAccount: {self.issuer} ({self.label})>"

    # ----- decode (reading an existing backup) ----------------------------- #
    @staticmethod
    def decode_archive(archive):
        return OTPAccount(
            label=archive.decode("label"),
            issuer=archive.decode("issuer"),
            secret=bytes(archive.decode("secret")),
            type=Type(archive.decode("type")),
            algorithm=Algorithm(archive.decode("algorithm")),
            digits=archive.decode("digits"),
            counter=archive.decode("counter"),
            period=archive.decode("period"),
            refDate=archive.decode("refDate"),
            hideInWidget=archive.decode("hideInWidget") or False,
            ID=archive.decode("ID"),
            hideInMacWidget=archive.decode("hideInMacWidget") or False,
            lastModified=archive.decode("lastModified"),
            icon=archive.decode("icon"),
            macWidgetIndex=archive.decode("macWidgetIndex"),
            widgetIndex=archive.decode("widgetIndex"),
        )

    # ----- encode (writing a v1.1 backup) ---------------------------------- #
    def encode_archive(self, archive):
        archive.encode("label", self.label)
        archive.encode("issuer", self.issuer)
        archive.encode("secret", self.secret)
        archive.encode("type", self.type.value)
        archive.encode("algorithm", self.algorithm.value)
        archive.encode("digits", self.digits)
        archive.encode("counter", self.counter)
        archive.encode("period", self.period)
        archive.encode("refDate", self.refDate)
        archive.encode("hideInWidget", self.hideInWidget)
        archive.encode("ID", self.ID)
        archive.encode("hideInMacWidget", self.hideInMacWidget)
        archive.encode("lastModified", self.lastModified)
        archive.encode("icon", self.icon)
        archive.encode("macWidgetIndex", self.macWidgetIndex)
        archive.encode("widgetIndex", self.widgetIndex)

    # ----- conversions ----------------------------------------------------- #
    def otp_uri(self):
        params = {
            "secret": base64.b32encode(self.secret).decode("utf-8").rstrip("="),
            "algorithm": self.algorithm.uri_value,
            "period": self.period,
            "digits": self.digits,
            "issuer": self.issuer,
            "counter": self.counter,
        }
        query = "&".join(
            f"{k}={quote(str(v))}" for k, v in params.items() if v
        )
        label = quote(f"{self.issuer}:{self.label}")
        return f"otpauth://{self.type.uri_value}/{label}?{query}"

    def public_dict(self):
        """Clean JSON-serialisable representation for the frontend."""
        return {
            "label": self.label,
            "issuer": self.issuer,
            "secret": base64.b32encode(self.secret).decode("utf-8").rstrip("="),
            "type": self.type.uri_value,
            "algorithm": self.algorithm.uri_value,
            "digits": self.digits,
            "counter": self.counter or 0,
            "period": self.period or 30,
            "otpauth_uri": self.otp_uri(),
        }


archiver.update_class_map({
    "NSMutableData": MutableData,
    "NSData": MutableData,
    "NSMutableString": MutableString,
    "NSString": MutableString,
    "ACOTPFolder": OTPFolder,
    "ACOTPAccount": OTPAccount,
})


# --------------------------------------------------------------------------- #
# RNCryptor / archiver customisations
# --------------------------------------------------------------------------- #
class RawRNCryptor(RNCryptor):
    """Like RNCryptor but returns raw bytes (the stock class UTF-8 decodes,
    which corrupts the binary NSKeyedArchive payload)."""

    def post_decrypt_data(self, data):
        return data[:-data[-1]]


class DangerousArchive(archiver.Archive):
    """Archive that wraps ``bytes`` as ``NSMutableData`` objects (OTP Auth
    stores secrets/WrappedData as data objects, not inline plist ``<data>``)."""

    primitive_types = [int, float, bool, str, plistlib.UID]

    def encode_data(self, obj, archive_obj):
        archive_obj["$class"] = self.uid_for_archiver("NSMutableData")
        archive_obj["NS.data"] = obj

    def encode_top_level(self, obj, archive_obj):
        if obj.__class__ is bytes:
            self.encode_data(obj, archive_obj)
        else:
            super().encode_top_level(obj, archive_obj)


# --------------------------------------------------------------------------- #
# Crypto helpers
# --------------------------------------------------------------------------- #
def _strip_pkcs7(data: bytes) -> bytes:
    return data[:-data[-1]]


def _pad_pkcs7(data: bytes) -> bytes:
    fill = 16 - (len(data) % 16)
    return data + bytes([fill]) * fill


def _unwrap_outer(blob: bytes) -> dict:
    """AES-CBC decrypt the outer wrapper -> the version dict."""
    key = hashlib.sha256(b"Authenticator").digest()
    data = AES.new(key, AES.MODE_CBC, bytes(16)).decrypt(blob)
    return archiver.Unarchive(_strip_pkcs7(data)).top_object()


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def decrypt_backup(blob: bytes, password: str) -> list:
    """Decrypt an ``.otpauthdb`` backup -> list of OTPAccount."""
    archive = _unwrap_outer(blob)
    version = archive.get("Version")

    if version == 1.0:
        iv = hashlib.sha1(archive["IV"].encode("utf-8")).digest()[:16]
        key = hashlib.sha256((archive["Salt"] + "-" + password).encode("utf-8")).digest()
        data = AES.new(key, AES.MODE_CBC, iv).decrypt(archive["WrappedData"])
        inner = archiver.Unarchive(_strip_pkcs7(data)).top_object()
    elif version == 1.1:
        data = RawRNCryptor().decrypt(archive["WrappedData"], password)
        inner = archiver.Unarchive(data).top_object()
    else:
        raise ValueError(f"Unsupported backup version: {version!r}")

    return [acct for folder in inner["Folders"] for acct in (folder.accounts or [])]


def encrypt_backup_v11(accounts: list, password: str) -> bytes:
    """Re-archive + encrypt accounts into a Version 1.1 (RNCryptor) backup."""
    folder = OTPFolder("Accounts", accounts, "1", timestamp(time.time()))
    inner = {"Folders": [folder], "DeletedAccountIDs": [], "DeletedFolderIDs": []}

    inner_bytes = DangerousArchive(inner).to_bytes()
    wrapped = RawRNCryptor().encrypt(inner_bytes, password)

    outer = {"Version": 1.1, "WrappedData": wrapped}
    outer_bytes = DangerousArchive(outer).to_bytes()

    key = hashlib.sha256(b"Authenticator").digest()
    return AES.new(key, AES.MODE_CBC, bytes(16)).encrypt(_pad_pkcs7(outer_bytes))


def renumber(accounts: list) -> list:
    """Assign sequential ID / widgetIndex (OTP Auth expects them)."""
    for i, acct in enumerate(accounts, start=1):
        acct.ID = str(i)
        acct.widgetIndex = i - 1
        if acct.lastModified is None:
            acct.lastModified = timestamp(time.time())
    return accounts


def account_from_google_auth(entry: dict) -> OTPAccount:
    """Map one entry from the user's CyberChef Google-Authenticator export.

    ``totpSecret`` is base32; ``digits`` / ``type`` / ``algorithm`` are enum
    names; ``name`` is the label.
    """
    secret_b32 = (entry.get("totpSecret") or "").strip().upper()
    secret_b32 += "=" * ((8 - len(secret_b32) % 8) % 8)
    secret = base64.b32decode(secret_b32)

    type_name = (entry.get("type") or "TOTP").upper()
    type_ = Type[type_name] if type_name in Type.__members__ else Type.TOTP
    algo_name = (entry.get("algorithm") or "SHA1").upper()
    algorithm = Algorithm[algo_name] if algo_name in Algorithm.__members__ else Algorithm.SHA1

    digits_raw = entry.get("digits", 6)
    if isinstance(digits_raw, str):
        digits = _GA_DIGITS.get(digits_raw.upper(), 6)
    else:
        digits = int(digits_raw) or 6

    return OTPAccount(
        label=entry.get("name") or entry.get("label") or "",
        issuer=entry.get("issuer") or "",
        secret=secret,
        type=type_,
        algorithm=algorithm,
        digits=digits,
        counter=int(entry.get("counter") or 0),
        period=int(entry.get("period") or 30),
    )


def account_from_public_dict(d: dict) -> OTPAccount:
    """Inverse of ``OTPAccount.public_dict`` (used by the encrypt-from-JSON tool)."""
    secret_b32 = (d.get("secret") or "").strip().upper()
    secret_b32 += "=" * ((8 - len(secret_b32) % 8) % 8)
    secret = base64.b32decode(secret_b32)

    type_ = {"hotp": Type.HOTP, "totp": Type.TOTP}.get(
        str(d.get("type", "totp")).lower(), Type.TOTP)
    algorithm = {
        "sha1": Algorithm.SHA1, "sha256": Algorithm.SHA256,
        "sha512": Algorithm.SHA512, "md5": Algorithm.MD5,
    }.get(str(d.get("algorithm", "sha1")).lower(), Algorithm.SHA1)

    return OTPAccount(
        label=d.get("label") or "",
        issuer=d.get("issuer") or "",
        secret=secret,
        type=type_,
        algorithm=algorithm,
        digits=int(d.get("digits") or 6),
        counter=int(d.get("counter") or 0),
        period=int(d.get("period") or 30),
    )
