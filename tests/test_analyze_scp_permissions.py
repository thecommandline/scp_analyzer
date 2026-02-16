from account_services import analyze_scp_permissions

def test_analyze_scp_permissions():
    # Test root level policy with full access
    root_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }]
    }

    # Test OU level policy with specific permissions
    ou_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:*", "iam:*"],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": ["ec2:DescribeInstances", "ec2:StartInstances"],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": ["dynamodb:Create*"],
                "Resource": "*"
            },
            {
                "Effect": "Deny",
                "Action": ["rds:*"],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": ["lambda:InvokeFunction"],
                "Condition": {
                    "StringEquals": {
                        "aws:PrincipalTag/Environment": "Production"
                    }
                },
                "Resource": "*"
            },
            {
                "Effect": "Deny",
                "Action": ["iam:*"],
                "Condition": {
                    "StringNotLike": {
                        "aws:PrincipalArn": ["arn:aws:iam::123456789012:*"]
                    }
                },
                "Resource": "*"
            }
        ]
    }

    # Test root level
    result_root = analyze_scp_permissions(root_policy, "123456789012", is_root=True)
    assert result_root['*'] == 'Full Access'

    # Test OU level
    result_ou = analyze_scp_permissions(ou_policy, "123456789012", is_root=False)
    assert result_ou['s3'] == 'Full Access'
    assert result_ou['ec2'] == 'Partial Access'
    assert result_ou['dynamodb'] == 'Partial Access'
    assert result_ou['rds'] == 'Explicit Deny'
    assert result_ou['lambda'] == 'Allowed (With Conditions)'
    assert result_ou['iam'] == 'Full Access'  # Because of the account exception

    # Test null policy
    result_null = analyze_scp_permissions(None, "123456789012", is_root=False)
    assert result_null == {}
