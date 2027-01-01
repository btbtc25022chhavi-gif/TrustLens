from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "TrustLens"
    APP_ENV: str = "development"
    DATABASE_URL: str

    GOOGLE_SAFE_BROWSING_API_KEY: str | None = None

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore"
    )


settings = Settings()
GOOGLE_SAFE_BROWSING_API_KEY: str = ""