import asyncio
import logging
import os
import pathlib
import shutil
import tempfile
from types import TracebackType
from typing import Final

from anyio import Path

_LOGGER = logging.getLogger(__name__)

CACHE_PATH_DEFAULT: Final = Path(os.getcwd()) / "casambi-bt-store"
CACHE_VERSION: Final = 2

# We need a global lock since there could be multiple Casambi instances
# with their own cache instances pointing to the same folder.
_cacheLock = asyncio.Lock()


def _blocking_delete(path: Path) -> None:
    shutil.rmtree(pathlib.Path(path))


def _blocking_atomic_write_bytes(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


async def atomic_write_bytes(path: Path | pathlib.Path, data: bytes) -> None:
    """Atomically write bytes to ``path`` via sibling temp file + fsync + os.replace."""
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, _blocking_atomic_write_bytes, pathlib.Path(path), data)


async def atomic_write_text(
    path: Path | pathlib.Path, text: str, encoding: str = "utf-8"
) -> None:
    """Atomically write UTF-8 text to ``path``."""
    await atomic_write_bytes(path, text.encode(encoding))


class Cache:
    def __init__(self, cachePath: Path | pathlib.Path | None) -> None:
        if cachePath is None:
            self._cachePath = CACHE_PATH_DEFAULT
        elif not isinstance(cachePath, Path):
            self._cachePath = Path(cachePath)
        else:
            self._cachePath = cachePath

        self._cacheVersionFile = self._cachePath / ".cachever"
        self._uuid: str | None = None
        _LOGGER.info("Selecting cache path %s", self._cachePath)

    async def setUuid(self, uuid: str) -> None:
        async with _cacheLock:
            self._uuid = uuid

    async def _ensureCacheValid(self) -> None:
        # We assume that we already have a lock when calling this function
        assert _cacheLock.locked()

        if await self._cachePath.exists():
            cacheVer = None
            if await self._cacheVersionFile.exists():
                try:
                    cacheVer = int((await self._cacheVersionFile.read_text()).strip())
                    _LOGGER.debug("Read cache version %i.", cacheVer)
                except (ValueError, OSError):
                    cacheVer = -1
                    _LOGGER.error("Failed to parse cache version.", exc_info=True)
            if cacheVer is None:
                cacheVer = 0
            if cacheVer < CACHE_VERSION:
                _LOGGER.warning(
                    "Cache is version %i, version %i is required. Recreating cache.",
                    cacheVer,
                    CACHE_VERSION,
                )
                loop = asyncio.get_running_loop()
                await loop.run_in_executor(None, _blocking_delete, self._cachePath)

        # This is not a redundant condition. We may have deleted the cache.
        if not await self._cachePath.exists():
            _LOGGER.info("Creating new cache.")
            await self._cachePath.mkdir(mode=0o700, parents=True, exist_ok=True)
            await atomic_write_text(self._cacheVersionFile, str(CACHE_VERSION))

    async def __aenter__(self) -> Path:
        await _cacheLock.acquire()

        try:
            if self._uuid is None:
                raise ValueError("UUID not set.")

            await self._ensureCacheValid()

            cacheDir = Path(self._cachePath / self._uuid)
            if not await cacheDir.exists():
                _LOGGER.debug("Creating cache entry for id %s", self._uuid)
                await cacheDir.mkdir(exist_ok=True)

            _LOGGER.debug("Returning cache path %s for id %s.", cacheDir, self._uuid)
            return cacheDir
        except BaseException:
            _cacheLock.release()
            raise

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        _cacheLock.release()

    async def invalidateCache(self) -> None:
        async with _cacheLock:
            if self._uuid is None:
                raise ValueError("UUID not set.")
            await self._ensureCacheValid()
            if not await (self._cachePath / self._uuid).exists():
                return
            _LOGGER.info("Deleting cache entry %s", self._uuid)
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None, _blocking_delete, self._cachePath / self._uuid
            )
