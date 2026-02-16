import boto3
import pytest
from botocore.stub import Stubber
from account_services import get_parent_chain


def test_get_parent_chain():
    client = boto3.client("organizations")
    stubber = Stubber(client)

    # Test account ID
    test_account_id = "123456789012"

    # Define the sequence of responses and their expected parameters
    test_sequences = [
        {
            "response": {
                "Parents": [{"Id": "ou-abcd-22222222", "Type": "ORGANIZATIONAL_UNIT"}]
            },
            "expected_params": {"ChildId": test_account_id},
        },
        {
            "response": {
                "Parents": [{"Id": "ou-abcd-11111111", "Type": "ORGANIZATIONAL_UNIT"}]
            },
            "expected_params": {"ChildId": "ou-abcd-22222222"},
        },
        {
            "response": {"Parents": [{"Id": "r-abcd", "Type": "ROOT"}]},
            "expected_params": {"ChildId": "ou-abcd-11111111"},
        },
    ]

    # Add expected responses to the stubber
    for seq in test_sequences:
        stubber.add_response("list_parents", seq["response"], seq["expected_params"])

    # Activate the stubber
    with stubber:
        # Call the function being tested
        result = get_parent_chain(client, test_account_id)

        # Verify the results
        expected_chain = ["r-abcd", "ou-abcd-11111111", "ou-abcd-22222222"]
        assert result == expected_chain

    # Verify all expected calls were made
    stubber.assert_no_pending_responses()


def test_get_parent_chain_error_handling():
    client = boto3.client("organizations")
    stubber = Stubber(client)

    test_account_id = "123456789012"

    # Mock an error response
    stubber.add_client_error(
        "list_parents",
        service_error_code="AccessDeniedException",
        service_message="You do not have sufficient access to perform this action.",
        expected_params={"ChildId": test_account_id},
    )

    with stubber:
        # Test error handling
        with pytest.raises(client.exceptions.AccessDeniedException):
            get_parent_chain(client, test_account_id)

    stubber.assert_no_pending_responses()
