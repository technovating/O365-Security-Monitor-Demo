"""One of the dashboard's two deliberate write modules (the other is
notification_settings.py, which writes to a local file, not the database).

queries.py is SELECT-only. This module issues INSERT and DELETE against
exactly one table, travel_exceptions, matching the narrow dashboard_reader
grants added for this feature:

    GRANT INSERT, DELETE ON travel_exceptions TO dashboard_reader;

Do not add other write operations here or elsewhere without deliberately
revisiting the database grants -- every other table remains structurally
read-only at the database layer.
"""

from datetime import date, datetime, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy.orm import Session

from . import models


class InvalidDateRange(ValueError):
    """Raised when end_date is before start_date."""


def create_travel_exception(
    session: Session,
    tenant_id: UUID,
    user_principal_name: str,
    start_date: date,
    end_date: date,
    state: Optional[str] = None,
    country: Optional[str] = None,
    reason: Optional[str] = None,
    created_by: Optional[str] = None,
) -> models.TravelException:
    if end_date < start_date:
        raise InvalidDateRange("end_date must be on or after start_date")

    exception = models.TravelException(
        tenant_id=tenant_id,
        user_principal_name=user_principal_name,
        start_date=start_date,
        end_date=end_date,
        # Blank stays None -- an unscoped exception exempts every location,
        # matching the feature's original behavior. See db/repository.py's
        # is_location_alert_exempt for how a set value narrows the match.
        state=state or None,
        country=country or None,
        reason=reason or None,
        created_by=created_by or None,
        created_at=datetime.now(timezone.utc),
    )
    session.add(exception)
    session.commit()
    return exception


def delete_travel_exception(session: Session, exception_id: UUID) -> bool:
    exception = session.get(models.TravelException, exception_id)
    if exception is None:
        return False

    session.delete(exception)
    session.commit()
    return True
