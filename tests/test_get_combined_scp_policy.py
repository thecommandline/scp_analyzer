import boto3
import pytest
import json
from botocore.stub import Stubber
from account_services import get_combined_scp_policy


def test_get_combined_scp_policy():
    client = boto3.client("organizations")
    stubber = Stubber(client)

    test_ou_id = "ou-abcd-11111111"

    # Mock response for list_policies_for_target
    list_policies_response = {
        "Policies": [
            {
                "Id": "p-12345678",
                "Name": "ProdWhiteList",
                "Type": "SERVICE_CONTROL_POLICY",
                "AwsManaged": False,
            },
            {
                "Id": "p-87654321",
                "Name": "DenyEC2Access",
                "Type": "SERVICE_CONTROL_POLICY",
                "AwsManaged": False,
            },
        ]
    }

    # Mock responses for describe_policy
    describe_policy_response_1 = {
        "Policy": {
            "PolicySummary": {
                "Id": "p-12345678",
                "Name": "ProdWhiteList",
                "Type": "SERVICE_CONTROL_POLICY",
                "AwsManaged": False,
            },
            "Content": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:*", "ec2:*", "dynamodb:*"],
                            "Resource": ["*"],
                        }
                    ],
                }
            ),
        }
    }

    describe_policy_response_2 = {
        "Policy": {
            "PolicySummary": {
                "Id": "p-87654321",
                "Name": "DenyEC2Access",
                "Type": "SERVICE_CONTROL_POLICY",
                "AwsManaged": False,
            },
            "Content": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Action": ["ec2:*"],
                            "Resource": ["*"],
                        }
                    ],
                }
            ),
        }
    }

    # Add responses to stubber
    stubber.add_response(
        "list_policies_for_target",
        list_policies_response,
        {"TargetId": test_ou_id, "Filter": "SERVICE_CONTROL_POLICY"},
    )

    stubber.add_response(
        "describe_policy", describe_policy_response_1, {"PolicyId": "p-12345678"}
    )

    stubber.add_response(
        "describe_policy", describe_policy_response_2, {"PolicyId": "p-87654321"}
    )

    with stubber:
        result = get_combined_scp_policy(client, test_ou_id)

        # Verify the result
        assert result is not None
        assert result["Version"] == "2012-10-17"
        assert len(result["Statement"]) == 2

        # Check first statement
        assert result["Statement"][0]["Effect"] == "Allow"
        assert result["Statement"][0]["Action"] == ["s3:*", "ec2:*", "dynamodb:*"]
        assert result["Statement"][0]["MetaData"]["SourcePolicyName"] == "ProdWhiteList"

        # Check second statement
        assert result["Statement"][1]["Effect"] == "Deny"
        assert result["Statement"][1]["Action"] == ["ec2:*"]
        assert result["Statement"][1]["MetaData"]["SourcePolicyName"] == "DenyEC2Access"

    stubber.assert_no_pending_responses()


def test_get_combined_scp_policy_no_policies():
    client = boto3.client("organizations")
    stubber = Stubber(client)

    test_ou_id = "ou-abcd-11111111"

    # Mock empty response
    list_policies_response = {"Policies": []}

    stubber.add_response(
        "list_policies_for_target",
        list_policies_response,
        {"TargetId": test_ou_id, "Filter": "SERVICE_CONTROL_POLICY"},
    )

    with stubber:
        result = get_combined_scp_policy(client, test_ou_id)
        assert result is None

    stubber.assert_no_pending_responses()


def test_get_combined_scp_policy_error():
    client = boto3.client("organizations")
    stubber = Stubber(client)

    test_ou_id = "ou-abcd-11111111"

    # Mock policy list response
    list_policies_response = {
        "Policies": [
            {
                "Id": "p-12345678",
                "Name": "DenyS3Access",
                "Type": "SERVICE_CONTROL_POLICY",
                "AwsManaged": False,
            }
        ]
    }

    stubber.add_response(
        "list_policies_for_target",
        list_policies_response,
        {"TargetId": test_ou_id, "Filter": "SERVICE_CONTROL_POLICY"},
    )

    # Mock error for describe_policy
    stubber.add_client_error(
        "describe_policy",
        service_error_code="PolicyNotFoundException",
        service_message="Policy not found",
        expected_params={"PolicyId": "p-12345678"},
    )

    with stubber:
        result = get_combined_scp_policy(client, test_ou_id)
        assert result is None

    stubber.assert_no_pending_responses()
