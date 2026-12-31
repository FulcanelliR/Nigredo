"""Tests for v2 bucket record handling."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from prima_materia import buckets as B


def test_v2_record_keys_on_bucket_url():
    v2 = {"id": 1021, "bucket": "x.s3-eu-west-1.amazonaws.com",
          "fileCount": 42, "type": "aws"}
    assert B._bucket_key(v2) == "x.s3-eu-west-1.amazonaws.com"


def test_v1_record_still_keys_on_url():
    v1 = {"url": "http://old.example/bucket", "num_files": 3, "type": "bucket"}
    assert B._bucket_key(v1) == "http://old.example/bucket"


def test_key_falls_back_to_id_then_empty():
    assert B._bucket_key({"id": 7}) == "7"
    assert B._bucket_key({}) == ""


def test_filecount_maps_across_shapes():
    assert B._bucket_filecount({"fileCount": 42}) == 42
    assert B._bucket_filecount({"num_files": 5}) == 5
    assert B._bucket_filecount({"files_count": 9}) == 9
    assert B._bucket_filecount({}) == 0
    assert B._bucket_filecount({"fileCount": 0}) == 0


def test_v2_type_enum_maps_to_provider():
    assert B._provider("aws") == "AWS S3"
    assert B._provider("azure") == "Azure Blob"
    assert B._provider("gcp") == "Google Cloud Storage"
    assert B._provider("dos") == "DigitalOcean Spaces"
    assert B._provider("bucket") == "AWS S3"
    assert B._provider("container") == "Azure Blob"


def test_azure_container_not_collapsed():
    """Azure containers on the same host stay distinct buckets."""
    a = {"id": 1, "bucket": "gxbackup.blob.core.windows.net",
         "container": "public", "type": "azure"}
    b = {"id": 2, "bucket": "gxbackup.blob.core.windows.net",
         "container": "documents", "type": "azure"}
    ka, kb = B._bucket_key(a), B._bucket_key(b)
    assert ka != kb, (ka, kb)
    assert ka == "gxbackup.blob.core.windows.net/public", ka
    assert kb == "gxbackup.blob.core.windows.net/documents", kb


def test_aws_key_has_no_container_suffix():
    aws = {"id": 3, "bucket": "x.s3-eu-west-1.amazonaws.com", "type": "aws"}
    assert B._bucket_key(aws) == "x.s3-eu-west-1.amazonaws.com"


def test_container_not_doubled_when_already_in_url():
    b = {"bucket": "host.blob.core.windows.net/docs", "container": "docs",
         "type": "azure"}
    assert B._bucket_key(b) == "host.blob.core.windows.net/docs"


def test_buckets_csv_survives_file_phase_timeout():
    """Buckets CSV is kept when the file-listing phase times out."""
    import tempfile
    import requests as _rq
    from unittest import mock

    d = Path(tempfile.mkdtemp())
    found = [
        {"id": 1, "bucket": "acme.s3.amazonaws.com", "fileCount": 3, "type": "aws"},
        {"id": 2, "bucket": "acme.blob.core.windows.net", "container": "public",
         "fileCount": 5, "type": "azure"},
    ]
    log = d / "cmd.log"
    with mock.patch.object(B, "search_buckets", return_value=found), \
         mock.patch.object(B, "search_files",
                           side_effect=_rq.Timeout("read timed out")):
        out = B.transmute("acme.com", d, log, api_key="x", tier="low",
                        assume_yes=True)
    assert out is not None and Path(out).is_file(), out
    text = Path(out).read_text()
    assert "acme.s3.amazonaws.com" in text, text
    assert "acme.blob.core.windows.net/public" in text, text


if __name__ == "__main__":
    for _n in [n for n in dir() if n.startswith("test_")]:
        globals()[_n]()
        print("PASS", _n)
    print("ok")
