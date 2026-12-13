"""Minimal self-test for cloud_harvest detection (no network).

Run from this folder:  python test_cloud_harvest.py
Covers each provider, the virtual-hosted-vs-object-path false positive, the
firebaseConfig value case, target-linking, and the R2 detect-only endpoint.
"""
import tempfile

from cloud_harvest import discover_cloud_refs, CloudHarvester


def _buckets(text):
    return {(r.provider, r.bucket) for r in discover_cloud_refs(text)}


def test_each_provider_detected():
    # Bucket names are >= 3 chars (S3/GCS minimum), which the detector enforces.
    cases = {
        ("AWS S3", "client-assets"): "https://client-assets.s3.amazonaws.com/logo.png",
        ("AWS S3", "client-backups"): "https://s3.us-west-2.amazonaws.com/client-backups/db.sql",
        ("GCS", "cpdata"): "https://storage.googleapis.com/cpdata/data.json",
        ("GCS", "cmedia"): "https://cmedia.storage.googleapis.com/x.js",
        ("Azure Blob", "acct/uploads"): "https://acct.blob.core.windows.net/uploads/a.pdf",
        ("DO Spaces", "myspace"): "https://myspace.nyc3.digitaloceanspaces.com/a",
        ("Backblaze B2", "bkbucket"): "https://bkbucket.s3.us-east-005.backblazeb2.com/x",
        ("Wasabi", "wbdata"): "https://s3.eu-central-1.wasabisys.com/wbdata/x",
        ("Firebase Storage", "myproj.appspot.com"): "https://firebasestorage.googleapis.com/v0/b/myproj.appspot.com/o/x",
    }
    for (prov, bucket), url in cases.items():
        found = _buckets(url)
        assert (prov, bucket) in found, f"{prov}/{bucket} not detected in {url}: {found}"


def test_no_object_path_false_positive():
    # A virtual-hosted URL must NOT also yield its object path as a "bucket".
    found = _buckets("https://client-assets.s3.amazonaws.com/logo.png")
    assert found == {("AWS S3", "client-assets")}, found


def test_firebase_config_value():
    found = _buckets("const c={storageBucket:'myapp.firebasestorage.app'};")
    assert ("Firebase Storage", "myapp.firebasestorage.app") in found, found


def test_target_linked():
    refs = discover_cloud_refs(
        "https://client-backups.s3.amazonaws.com/x "
        "https://randomthirdparty.s3.amazonaws.com/y")
    h = CloudHarvester(tempfile.mkdtemp(), target_domain="client.com", probe=False)
    h.note_refs(refs)
    linked = {r.bucket for r in h.refs.values() if r.target_linked}
    assert "client-backups" in linked, linked
    assert "randomthirdparty" not in linked, linked


def test_r2_s3_endpoint_is_detect_only():
    refs = discover_cloud_refs(
        "https://abcd1234abcd1234abcd1234abcd1234.r2.cloudflarestorage.com/o")
    assert refs and refs[0].probe_style == "none", refs


def test_trailing_boundary_blocks_lookalike_host():
    # A phishing-style host must NOT be read as a real S3 bucket.
    found = _buckets("https://client.s3.amazonaws.com.evil.com/x")
    assert ("AWS S3", "client") not in found, found


def test_r2_dev_reported_exposed():
    refs = discover_cloud_refs("https://pub-deadbeef12.r2.dev/file.png")
    assert refs and refs[0].access.startswith("PUBLIC"), refs
    assert refs[0].probe_style == "info", refs


def test_same_bucket_deduped_across_styles():
    refs = discover_cloud_refs(
        "https://mybucket.s3.amazonaws.com/a "
        "https://s3.us-east-1.amazonaws.com/mybucket/b")
    aws = [r for r in refs if r.provider == "AWS S3" and r.bucket == "mybucket"]
    assert len(aws) == 1, aws


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    for fn in fns:
        fn()
        print("PASS", fn.__name__)
    print(f"ALL {len(fns)} PASSED")
