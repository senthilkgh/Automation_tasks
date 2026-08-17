"""
Run with: python3 examples/azure/blob_practice.py
Requires Azurite running (start-services.sh starts it automatically).
"""
from azure.storage.blob import BlobServiceClient

CONN_STR = "UseDevelopmentStorage=true"


def blob_lifecycle():
    client = BlobServiceClient.from_connection_string(CONN_STR)
    container = client.get_container_client("iaas-lab")
    if not container.exists():
        client.create_container("iaas-lab")

    container.upload_blob("note.txt", b"hello from Azurite", overwrite=True)
    print("Blobs:", [b.name for b in container.list_blobs()])


if __name__ == "__main__":
    blob_lifecycle()
