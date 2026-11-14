from guard_core.models import SecurityConfig, SyncSecurityConfig
from guard_core.protocols.redis_protocol import RedisHandlerProtocol
from guard_core.sync.protocols.redis_protocol import SyncRedisHandlerProtocol


class AsyncStore:
    async def get(self, provider: str) -> set[str] | None:
        return None

    async def set(
        self, provider: str, ranges: set[str], ttl: int | None = None
    ) -> None:
        return None

    async def clear(self) -> None:
        return None


class SyncStore:
    def get(self, provider: str) -> set[str] | None:
        return None

    def set(self, provider: str, ranges: set[str], ttl: int | None = None) -> None:
        return None

    def clear(self) -> None:
        return None


def async_factory(redis_handler: RedisHandlerProtocol | None) -> AsyncStore:
    return AsyncStore()


def sync_factory(redis_handler: SyncRedisHandlerProtocol | None) -> SyncStore:
    return SyncStore()


async_config = SecurityConfig(cloud_ip_store=AsyncStore())
async_config.cloud_ip_store = AsyncStore()
async_config.cloud_ip_store = async_factory
async_config.cloud_ip_store = None

sync_config = SyncSecurityConfig(cloud_ip_store=SyncStore())
sync_config.cloud_ip_store = SyncStore()
sync_config.cloud_ip_store = sync_factory
sync_config.cloud_ip_store = None
