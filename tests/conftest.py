
import pytest
from fastapi.testclient import TestClient

from app.vulnerable.main import app as vulnerable_app
from app.secured.main import app as secured_app
from app.shared.models import MockModel


@pytest.fixture(params=[
    ("vulnerable", vulnerable_app, "vulnerable"),
    ("secured", secured_app, "controlled"),
])
def target(request):
    name, application, mode = request.param

    # Replace the application's model for this test.
    application.state.model = MockModel(mode=mode)

    return {
        "name": name,
        "client": TestClient(application),
    }
