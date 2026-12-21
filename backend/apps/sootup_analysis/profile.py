"""Reviewed release and method allowlist. No request-supplied build inputs."""
from pathlib import Path

JAVA = Path(__file__).parent / "java"
TARGET = JAVA / "target"
# Reviewed build input only. The tag archive's POM and all 144 Java files
# matched the Maven artifacts below byte for byte.
PLEXUS = {
    "repository": "codehaus-plexus/plexus-archiver",
    "release": "org.codehaus.plexus:plexus-archiver:4.7.1",
    "tag": "plexus-archiver-4.7.1",
    "revision": "e7cbadba1b5c78192677da95b355dd790f3a4535",
    "pom_sha256": "39bf67788e1aa771b189b6f6386d29af0293a463ca1e05e26937bdc1895e7a2f",
    "source_sha256": "c29172936d06fc7ba0eb102f5356294fc776d848dcabfea86579c7df04283bde",
}
REVISION_ALIASES = {(PLEXUS["repository"], PLEXUS["tag"]): PLEXUS["revision"]}
PACKAGE = "org.apache.commons:commons-compress"
VERSION = "1.23.0"
DIGEST = "c267f17160e9ef662b4d78b7f29dca7c82b15c5cff2cb6a9865ef4ab3dd5b787"
ENTRIES = {
    "read": "<org.codehaus.plexus.archiver.tar.TarFile: java.io.InputStream getInputStream(org.apache.commons.compress.archivers.ArchiveEntry)>",
    "close": "<org.codehaus.plexus.archiver.tar.TarFile: void close()>",
}
MAPPINGS = {
    ("CVE-2023-42503", PACKAGE, VERSION): {
        "method": "<org.apache.commons.compress.archivers.tar.TarArchiveEntry: java.time.Instant parseInstantFromDecimalSeconds(java.lang.String)>",
        "evidence": {
            "advisory": "https://nvd.nist.gov/vuln/detail/CVE-2023-42503",
            "verification": "javap -p -c: 1.23.0 directly constructs BigDecimal. 1.24.0 validates PAX timestamp length and format first.",
        },
    }
}
