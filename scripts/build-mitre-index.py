
import hashlib
import json
import sys
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent

SOURCE_FILE = (
    ROOT_DIR
    / "deployment"
    / "reference"
    / "mitre"
    / "enterprise-attack-20.1.json"
)

OUTPUT_FILE = (
    ROOT_DIR
    / "deployment"
    / "reference"
    / "mitre"
    / "mitre-index.json"
)

ATTACK_VERSION = "20.1"


def calculate_sha256(file_path):
    """Calculate SHA-256 checksum without loading the full file into memory."""

    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def load_source_dataset():
    """Load the official MITRE ATT&CK STIX dataset."""

    if not SOURCE_FILE.is_file():
        print(f"[ERROR] MITRE source file not found: {SOURCE_FILE}")
        return None

    print("[INFO] Loading MITRE ATT&CK source dataset...")

    try:
        with SOURCE_FILE.open("r", encoding="utf-8") as file:
            dataset = json.load(file)

    except (json.JSONDecodeError, OSError) as error:
        print(f"[ERROR] Unable to read MITRE dataset: {error}")
        return None

    objects = dataset.get("objects")

    if not isinstance(objects, list):
        print("[ERROR] Invalid STIX bundle: objects array not found")
        return None

    print(f"[PASS] Source dataset loaded: {len(objects)} STIX objects")

    return objects


def build_mitre_index(objects):
    """Extract Enterprise ATT&CK tactics and techniques."""

    tactics = {}
    techniques = {}

    # --------------------------------------------------------
    # Extract Enterprise ATT&CK tactics
    # --------------------------------------------------------

    for item in objects:

        if item.get("type") != "x-mitre-tactic":
            continue

        if item.get("revoked") or item.get("x_mitre_deprecated"):
            continue

        domains = item.get("x_mitre_domains", [])

        if "enterprise-attack" not in domains:
            continue

        short_name = item.get("x_mitre_shortname")
        name = item.get("name")

        if short_name and name:
            tactics[short_name] = name

    # --------------------------------------------------------
    # Extract Enterprise ATT&CK techniques and sub-techniques
    # --------------------------------------------------------

    for item in objects:

        if item.get("type") != "attack-pattern":
            continue

        if item.get("revoked") or item.get("x_mitre_deprecated"):
            continue

        domains = item.get("x_mitre_domains", [])

        if "enterprise-attack" not in domains:
            continue

        external_id = None

        for reference in item.get("external_references", []):

            if reference.get("source_name") == "mitre-attack":
                external_id = reference.get("external_id")
                break

        if not external_id:
            continue

        associated_tactics = []

        for phase in item.get("kill_chain_phases", []):

            if phase.get("kill_chain_name") == "mitre-attack":
                tactic = phase.get("phase_name")

                if tactic:
                    associated_tactics.append(tactic)

        techniques[external_id] = {
            "name": item.get("name"),
            "tactics": sorted(set(associated_tactics)),
            "isSubtechnique": item.get(
                "x_mitre_is_subtechnique", False
            )
        }

    if not tactics:
        raise ValueError("No Enterprise ATT&CK tactics extracted")

    if not techniques:
        raise ValueError("No Enterprise ATT&CK techniques extracted")

    return tactics, techniques


def main():

    print("=" * 65)
    print("WIPRO MDR - MITRE ATT&CK REFERENCE INDEX BUILDER")
    print("=" * 65)

    objects = load_source_dataset()

    if objects is None:
        return 1

    try:
        tactics, techniques = build_mitre_index(objects)

    except ValueError as error:
        print(f"[ERROR] {error}")
        return 1

    print(f"[PASS] Enterprise tactics extracted: {len(tactics)}")
    print(f"[PASS] Enterprise techniques extracted: {len(techniques)}")

    print("[INFO] Calculating source SHA-256 checksum...")

    source_checksum = calculate_sha256(SOURCE_FILE)

    index = {
        "schemaVersion": "1.0",
        "attackVersion": ATTACK_VERSION,
        "source": {
            "name": "MITRE ATT&CK Enterprise",
            "version": ATTACK_VERSION,
            "file": SOURCE_FILE.name,
            "sha256": source_checksum
        },
        "statistics": {
            "tactics": len(tactics),
            "techniquesAndSubtechniques": len(techniques)
        },
        "tactics": tactics,
        "techniques": techniques
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(
            index,
            file,
            indent=2,
            ensure_ascii=False
        )

    output_size = OUTPUT_FILE.stat().st_size

    print("[PASS] MITRE index generated successfully")
    print(f"[INFO] Output: {OUTPUT_FILE}")
    print(f"[INFO] Index size: {output_size:,} bytes")
    print(f"[INFO] SHA-256: {source_checksum}")

    print("=" * 65)

    return 0


if __name__ == "__main__":
    sys.exit(main())
