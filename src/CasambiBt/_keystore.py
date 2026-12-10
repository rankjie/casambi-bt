import binascii
import logging
import pickle
from dataclasses import dataclass
from typing import Final

from ._cache import Cache, atomic_write_bytes


@dataclass()
class Key:
    id: int
    type: int
    role: int
    name: str
    key: bytes


KEY_CACHE_FILE: Final = "keys.pck"


class KeyStore:
    def __init__(self, cache: Cache) -> None:
        self._keys: list[Key] = []
        self._logger = logging.getLogger(__name__)

        self._cache = cache

    async def load(self) -> None:
        self._logger.info("Loading keys...")
        async with self._cache as cachePath:
            keyFile = cachePath / KEY_CACHE_FILE
            if not await keyFile.exists():
                self._logger.debug("No cached keys.")
                return
            try:
                key_bytes = await keyFile.read_bytes()
                loaded = pickle.loads(key_bytes)
                if not isinstance(loaded, list) or not all(
                    isinstance(item, Key) for item in loaded
                ):
                    raise TypeError("Cached keys payload has unexpected type.")
                self._keys = loaded
                self._logger.debug(f"Loaded {len(self._keys)} keys.")
            except (
                pickle.UnpicklingError,
                EOFError,
                ValueError,
                AttributeError,
                TypeError,
                OSError,
            ):
                self._logger.warning(
                    "Cached keys file is corrupt; discarding and rebuilding from network config.",
                    exc_info=True,
                )
                self._keys = []
                await keyFile.unlink(missing_ok=True)

    async def _save(self) -> None:
        self._logger.info("Saving keys...")
        async with self._cache as cachePath:
            key_bytes = pickle.dumps(self._keys)
            await atomic_write_bytes(cachePath / KEY_CACHE_FILE, key_bytes)
            self._logger.debug(f"Saved {len(self._keys)} keys.")

    async def addKey(self, dict: dict) -> None:
        if "id" not in dict:
            raise KeyError("id")
        id = int(dict["id"])
        if id < 0:
            raise ValueError("id")

        if "type" not in dict:
            raise KeyError("type")
        type = int(dict["type"])
        if type < 0 or type > 0xFF:
            raise ValueError("type")

        if "role" not in dict:
            raise KeyError("role")
        role = int(dict["role"])
        if role < 0 or role > 3:
            raise ValueError("role")

        if "name" not in dict:
            raise KeyError("name")
        name = dict["name"]

        if "key" not in dict:
            raise KeyError("key")
        try:
            key = binascii.a2b_hex(dict["key"])
        except binascii.Error:
            raise ValueError("key")

        keyObj = Key(id, type, role, name, key)
        for idx, existing in enumerate(self._keys):
            if existing.id == id:
                if existing == keyObj:
                    self._logger.info(f"Key with id {id} already exists. Skipping...")
                    return
                self._keys[idx] = keyObj
                self._logger.info(f"Updated key {name} (id={id}, role={role}) in store.")
                await self._save()
                return

        self._keys.append(keyObj)
        self._logger.info(f"Added key {name} with role {role} to store.")
        await self._save()

    async def clear(self, save: bool = False) -> None:
        self._keys.clear()
        self._logger.info("Keystore cleared.")
        if save:
            await self._save()

    def getKey(self) -> Key | None:
        key: Key | None = None
        for k in self._keys:
            if not key:
                key = k
            elif key.role < k.role:
                key = k
        return key
