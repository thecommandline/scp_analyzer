import boto3
import json

allowed_services_global = None


def get_parent_chain(client, account_id):
    parent_chain = []
    current_id = account_id
    while True:
        resp = client.list_parents(ChildId=current_id)
        parent = resp["Parents"][0]
        parent_chain.append(parent["Id"])
        if parent["Type"] == "ROOT":
            break
        current_id = parent["Id"]
    return parent_chain[::-1]


def list_attached_scps(client, target_id):
    """
    List all SCP policies attached to a given OU or account.

    Args:
        client: boto3 organizations client
        target_id: str, the ID of the OU (starts with 'ou-') or account (12-digit number)

    Returns:
        list of dictionaries containing policy details
    """
    try:
        paginator = client.get_paginator("list_policies_for_target")
        policies = []

        for page in paginator.paginate(
            TargetId=target_id, Filter="SERVICE_CONTROL_POLICY"
        ):
            policies.extend(page["Policies"])

        return policies

    except client.exceptions.InvalidInputException:
        print(f"Invalid target ID: {target_id}")
        return []
    except client.exceptions.AccessDeniedException:
        print("Access denied when trying to list policies")
        return []
    except Exception as e:
        print(f"Error listing policies: {str(e)}")
        return []


def get_combined_scp_policy(client, target_id):
    """
    Get all SCP policies attached to a target and combine them into a single policy.

    Args:
        client: boto3 organizations client
        target_id: str, the ID of the OU (starts with 'ou-') or account (12-digit number)

    Returns:
        dict: Combined policy document with all statements from attached policies
        None: If no policies found or error occurs
    """
    try:
        # Get list of attached policies
        attached_policies = list_attached_scps(client, target_id)
        if not attached_policies:
            return None

        combined_statements = []

        # Fetch and process each policy
        for policy in attached_policies:
            policy_detail = client.describe_policy(PolicyId=policy["Id"])

            # Parse the policy content
            policy_content = json.loads(policy_detail["Policy"]["Content"])

            # Add source policy information as metadata to each statement
            for statement in policy_content.get("Statement", []):
                statement["MetaData"] = {
                    "SourcePolicyId": policy["Id"],
                    "SourcePolicyName": policy["Name"],
                }
                combined_statements.append(statement)

        # Create the combined policy
        combined_policy = {"Version": "2012-10-17", "Statement": combined_statements}

        return combined_policy

    except client.exceptions.PolicyNotFoundException:
        print(f"One or more policies not found for target: {target_id}")
        return None
    except client.exceptions.AccessDeniedException:
        print("Access denied when trying to get policy details")
        return None
    except Exception as e:
        print(f"Error getting combined policy: {str(e)}")
        return None


def analyze_scp_permissions(combined_policy, account_id, is_root=False):
    global allowed_services_global
    current_ou_services = {}

    if not combined_policy:
        return {}

    def extract_service_from_action(action):
        return action.split(":")[0] if ":" in action else action

    def process_statement(statement):
        effect = statement.get("Effect", "Deny")
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        has_conditions = "Condition" in statement

        # Check for account exception in deny statements
        if (
            effect.lower() == "deny"
            and has_conditions
            and "StringNotLike" in statement["Condition"]
            and "aws:PrincipalArn" in statement["Condition"]["StringNotLike"]
        ):
            # Check if the account ID matches exactly or is part of an ARN pattern
            exception_value = statement["Condition"]["StringNotLike"][
                "aws:PrincipalArn"
            ]
            if isinstance(exception_value, str):
                exception_value = [exception_value]

            for value in exception_value:
                # Direct account ID match
                if value == account_id:
                    return {}  # Skip this deny statement
                # ARN pattern match
                if f"arn:aws:iam::{account_id}:" in value:
                    return {}  # Skip this deny statement

        services = {}
        for action in actions:
            service = extract_service_from_action(action)

            if effect.lower() == "allow":
                if action == "*:*" or action == "*":
                    services["*"] = "Full Access"
                elif action.endswith(":*"):
                    service = action.split(":")[0]
                    services[service] = (
                        "Full Access"
                        if not has_conditions
                        else "Allowed (With Conditions)"
                    )
                else:
                    services[service] = (
                        "Partial Access"
                        if not has_conditions
                        else "Allowed (With Conditions)"
                    )
            elif effect.lower() == "deny":
                if action == "*:*" or action == "*":
                    services["*"] = "Explicit Deny"
                elif action.endswith(":*"):
                    service = action.split(":")[0]
                    services[service] = "Explicit Deny"

        return services

    # Process all statements
    has_full_access = False
    explicit_denies = {}
    allowed_services = {}

    # First pass: collect full access, explicit denies, and allowed services
    for statement in combined_policy.get("Statement", []):
        statement_services = process_statement(statement)

        for service, access in statement_services.items():
            if service == "*" and access == "Full Access":
                has_full_access = True
            elif access == "Explicit Deny":
                explicit_denies[service] = "Explicit Deny"
            elif access != "Explicit Deny":
                if service not in allowed_services or access == "Full Access":
                    allowed_services[service] = access

    # Build final permissions
    if has_full_access:
        current_ou_services = {"*": "Full Access"}
        # Add explicit denies on top of full access
        current_ou_services.update(explicit_denies)
    else:
        current_ou_services = allowed_services
        current_ou_services.update(explicit_denies)

    # Handle global permissions
    if is_root:
        allowed_services_global = current_ou_services.copy()
    else:
        if allowed_services_global is None:
            allowed_services_global = {}

        if "*" in allowed_services_global:
            # If current level has no wildcard, remove it from global
            if not has_full_access:
                result = {}
                # Convert wildcard to explicit allows for each service in current level
                for service, access in current_ou_services.items():
                    if access != "Explicit Deny":
                        result[service] = access
                # Add explicit denies
                result.update(explicit_denies)
                allowed_services_global = result
            else:
                # Keep wildcard and add explicit denies
                result = {"*": "Full Access"}
                result.update(explicit_denies)
                allowed_services_global = result
        else:
            # Normal permission comparison
            final_services = {}
            all_services = set(
                list(current_ou_services.keys()) + list(allowed_services_global.keys())
            )

            for service in all_services:
                if service == "*":
                    continue

                if (
                    service in current_ou_services
                    and service in allowed_services_global
                ):
                    if (
                        current_ou_services[service] == "Explicit Deny"
                        or allowed_services_global[service] == "Explicit Deny"
                    ):
                        final_services[service] = "Explicit Deny"
                    elif current_ou_services[service] not in [
                        "Implicit Deny"
                    ] and allowed_services_global[service] not in ["Implicit Deny"]:
                        final_services[service] = current_ou_services[service]
                    else:
                        final_services[service] = "Implicit Deny"
                else:
                    final_services[service] = "Implicit Deny"

            allowed_services_global = final_services

    return allowed_services_global


if __name__ == "__main__":
    account_id = "123456789012"
    client = boto3.client("organizations")
    parent_chain = get_parent_chain(client, account_id)
    for ou in parent_chain:
        ou_policy = get_combined_scp_policy(client, ou)
        is_root = True if ou.startswith("r-") else False
        analyze_scp_permissions(ou_policy, account_id, is_root)

    print(allowed_services_global)
