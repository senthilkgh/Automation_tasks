"""
Run with: python3 examples/aws/moto_practice.py
No Docker, no signup — Moto mocks boto3 calls in-process.
"""
from moto import mock_aws
import boto3


@mock_aws
def s3_lifecycle():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="moto-training")
    print("Buckets:", [b["Name"] for b in s3.list_buckets()["Buckets"]])
    s3.delete_bucket(Bucket="moto-training")


@mock_aws
def dynamodb_lifecycle():
    ddb = boto3.resource("dynamodb", region_name="us-east-1")
    table = ddb.create_table(
        TableName="servers",
        KeySchema=[{"AttributeName": "hostname", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "hostname", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    table.put_item(Item={"hostname": "rhel9-web01"})
    print("Item:", table.get_item(Key={"hostname": "rhel9-web01"}).get("Item"))


if __name__ == "__main__":
    s3_lifecycle()
    dynamodb_lifecycle()
