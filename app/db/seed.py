from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crypto.keys import KeyVault, get_key_vault
from app.models import Account, Device, User

DEFAULT_USERS = [
    {"username": "rahul", "full_name": "Rahul Sharma", "email": "rahul@offlinepay.demo", "account_number": "OFP-1001", "label": "Rahul Primary", "balance_paise": 1000000},
    {"username": "aman", "full_name": "Aman Verma", "email": "aman@offlinepay.demo", "account_number": "OFP-1002", "label": "Aman Primary", "balance_paise": 500000},
    {"username": "priya", "full_name": "Priya Nair", "email": "priya@offlinepay.demo", "account_number": "OFP-1003", "label": "Priya Primary", "balance_paise": 1500000},
    {"username": "john", "full_name": "John Mathew", "email": "john@offlinepay.demo", "account_number": "OFP-1004", "label": "John Primary", "balance_paise": 800000},
]

DEFAULT_NODES = [
    {
        "device_code": "rahul-device",
        "name": "Rahul's Device",
        "owner": "rahul",
        "is_bridge": False,
        "is_online": True,
        "has_internet": False,
        "x": 90.0,
        "y": 210.0,
        "neighbors": ["aman-device", "relay-5", "priya-device"],
    },
    {
        "device_code": "aman-device",
        "name": "Aman's Device",
        "owner": "aman",
        "is_bridge": False,
        "is_online": True,
        "has_internet": False,
        "x": 260.0,
        "y": 90.0,
        "neighbors": ["rahul-device", "john-device", "relay-5"],
    },
    {
        "device_code": "priya-device",
        "name": "Priya's Device",
        "owner": "priya",
        "is_bridge": False,
        "is_online": True,
        "has_internet": False,
        "x": 250.0,
        "y": 340.0,
        "neighbors": ["rahul-device", "relay-6", "relay-5"],
    },
    {
        "device_code": "relay-5",
        "name": "Device 5 (Relay)",
        "owner": None,
        "is_bridge": False,
        "is_online": True,
        "has_internet": False,
        "x": 380.0,
        "y": 210.0,
        "neighbors": ["rahul-device", "aman-device", "priya-device", "john-device", "relay-6", "relay-7"],
    },
    {
        "device_code": "john-device",
        "name": "John's Device",
        "owner": "john",
        "is_bridge": False,
        "is_online": True,
        "has_internet": False,
        "x": 520.0,
        "y": 100.0,
        "neighbors": ["aman-device", "relay-5", "relay-7", "bridge-1"],
    },
    {
        "device_code": "relay-6",
        "name": "Device 6 (Relay)",
        "owner": None,
        "is_bridge": False,
        "is_online": True,
        "has_internet": False,
        "x": 520.0,
        "y": 340.0,
        "neighbors": ["priya-device", "relay-5", "relay-7", "bridge-2"],
    },
    {
        "device_code": "relay-7",
        "name": "Device 7 (Relay)",
        "owner": None,
        "is_bridge": False,
        "is_online": True,
        "has_internet": False,
        "x": 660.0,
        "y": 220.0,
        "neighbors": ["relay-5", "john-device", "relay-6", "bridge-1", "bridge-2"],
    },
    {
        "device_code": "bridge-1",
        "name": "Internet Bridge 1",
        "owner": None,
        "is_bridge": True,
        "is_online": True,
        "has_internet": True,
        "x": 820.0,
        "y": 130.0,
        "neighbors": ["john-device", "relay-7", "bridge-2"],
    },
    {
        "device_code": "bridge-2",
        "name": "Internet Bridge 2",
        "owner": None,
        "is_bridge": True,
        "is_online": True,
        "has_internet": True,
        "x": 820.0,
        "y": 310.0,
        "neighbors": ["relay-6", "relay-7", "bridge-1"],
    },
]


def seed_database(db: Session, key_vault: KeyVault | None = None, reset_devices: bool = False) -> None:
    vault = key_vault or get_key_vault()
    users_by_username: dict[str, User] = {}

    for u in DEFAULT_USERS:
        user = db.execute(select(User).where(User.username == u["username"])).scalar_one_or_none()
        if not user:
            user = User(username=u["username"], full_name=u["full_name"], email=u["email"], is_active=True)
            db.add(user)
            db.flush()
        users_by_username[u["username"]] = user

        account = db.execute(select(Account).where(Account.account_number == u["account_number"])).scalar_one_or_none()
        if not account:
            db.add(
                Account(
                    user_id=user.id,
                    account_number=u["account_number"],
                    label=u["label"],
                    balance_paise=u["balance_paise"],
                    currency="INR",
                )
            )

    if reset_devices:
        existing_devices = db.execute(select(Device)).scalars().all()
        for dev in existing_devices:
            db.delete(dev)
        db.flush()

    for n in DEFAULT_NODES:
        device = db.execute(select(Device).where(Device.device_code == n["device_code"])).scalar_one_or_none()
        pub_keys = vault.ensure_device_keys(n["device_code"])
        owner_user = users_by_username.get(n["owner"]) if n["owner"] else None
        if not device:
            db.add(
                Device(
                    device_code=n["device_code"],
                    name=n["name"],
                    owner_user_id=owner_user.id if owner_user else None,
                    public_enc_key_b64=pub_keys["public_enc_key_b64"],
                    public_sig_key_b64=pub_keys["public_sig_key_b64"],
                    key_id=pub_keys["key_id"],
                    is_bridge=n["is_bridge"],
                    is_online=n["is_online"],
                    has_internet=n["has_internet"],
                    position_x=n["x"],
                    position_y=n["y"],
                    neighbor_codes=list(n["neighbors"]),
                    received_count=0,
                    forwarded_count=0,
                )
            )

    db.commit()
