import datetime
from typing import Optional


class LoginEvent:
    def __init__(
        self,
        user: str,
        state: Optional[str],
        country: Optional[str],
        time: Optional[datetime.datetime] = None,
    ) -> None:
        self.user = user
        self.state = state
        self.country = country
        self.time = time or datetime.datetime.now()

    def display(self) -> str:
        return (
            f"User: {self.user}\n"
            f"Location: {self.state}, {self.country}\n"
            f"Time: {self.time}"
        )