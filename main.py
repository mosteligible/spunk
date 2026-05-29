import splunklib.client as client

from config import settings


def main():
    if settings.token is not None:
        service = client.connect(
            host=settings.host,
            port=settings.port,
            scheme=settings.scheme,
            verify=settings.verify,
            token=settings.token.get_secret_value(),
        )
    else:
        service = client.connect(
            host=settings.host,
            port=settings.port,
            scheme=settings.scheme,
            verify=settings.verify,
            username=settings.username,
            password=settings.password.get_secret_value(),
        )

    return service


if __name__ == "__main__":
    main()
