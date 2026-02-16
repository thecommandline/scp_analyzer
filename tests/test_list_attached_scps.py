import boto3
import pytest
from botocore.stub import Stubber
from account_services import (
    list_attached_scps,
)  # Adjust this import based on your actual module name


def test_list_attached_scps_with_pagination():
    client = boto3.client("organizations")
    stubber = Stubber(client)

    test_ou_id = "ou-abcd-11111111"

    # First page response
    mock_response_1 = {
        "Policies": [
            {
                "Id": "p-12345678",
                "Name": "DenyS3Access",
                "Type": "SERVICE_CONTROL_POLICY",
                "AwsManaged": False,
            }
        ],
        "NextToken": "token123",
    }

    # Second page response
    mock_response_2 = {
        "Policies": [
            {
                "Id": "p-87654321",
                "Name": "DenyEC2Access",
                "Type": "SERVICE_CONTROL_POLICY",
                "AwsManaged": False,
            }
        ]
    }

    # Add responses for both pages
    stubber.add_response(
        "list_policies_for_target",
        mock_response_1,
        {"TargetId": test_ou_id, "Filter": "SERVICE_CONTROL_POLICY"},
    )

    stubber.add_response(
        "list_policies_for_target",
        mock_response_2,
        {
            "TargetId": test_ou_id,
            "Filter": "SERVICE_CONTROL_POLICY",
            "NextToken": "token123",
        },
    )

    with stubber:
        result = list_attached_scps(client, test_ou_id)
        assert len(result) == 2
        assert result[0]["Name"] == "DenyS3Access"
        assert result[1]["Name"] == "DenyEC2Access"

    stubber.assert_no_pending_responses()


def test_list_attached_scps_error():
    client = boto3.client("organizations")
    stubber = Stubber(client)

    test_invalid_id = "invalid-id"

    # Mock error response
    stubber.add_client_error(
        "list_policies_for_target",
        service_error_code="InvalidInputException",
        service_message="Invalid TargetId",
        expected_params={
            "TargetId": test_invalid_id,
            "Filter": "SERVICE_CONTROL_POLICY",
        },
    )

    with stubber:
        result = list_attached_scps(client, test_invalid_id)
        assert result == []

    stubber.assert_no_pending_responses()
