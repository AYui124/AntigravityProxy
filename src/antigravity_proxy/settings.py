from pathlib import Path
from urllib.parse import quote

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from antigravity_proxy.paths import AppPaths


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ANTIGRAVITY_PROXY_")

    data_dir: Path = Path("data")
    agy_executable: Path | None = None
    max_request_body_bytes: int = Field(default=33_554_432, gt=0)
    trusted_proxies: list[str] = Field(default_factory=list)

    @property
    def database_url(self) -> str:
        database = AppPaths.from_settings(self).database.as_posix()
        return f"sqlite+aiosqlite:///{quote(database, safe='/:')}"


def load_settings() -> Settings:
    return Settings()
