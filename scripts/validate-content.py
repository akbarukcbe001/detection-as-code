#!/usr/bin/env python3

"""
Wipro MDR - Detection-as-Code Content Validator

Validates analytics rule packages before deployment.

Checks:
1. YAML syntax and parsing
2. JSON Schema compliance
3. Analytics rule ID uniqueness
4. KQL file existence and non-empty content
5. README existence and non-empty content

Execution:
    python scripts/validate-content.py

Dependencies:
    pip install -r requirements.txt
"""

import sys
from pathlib import Path
from collections import defaultdict

try:
    import yaml
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError as exc:
    print(f"[ERROR] Missing Python dependency: {exc.name}")
    print("[INFO] Install dependencies using:")
    print("       pip install -r requirements.txt")
    sys.exit(2)


# --------------------------------------------------
# Repository configuration
# --------------------------------------------------

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent

ANALYTICS_RULES_DIR = (
    REPOSITORY_ROOT / "sentinel-content" / "analytics-rules"
)

SCHEMA_FILE = (
    REPOSITORY_ROOT
    / "deployment"
    / "schemas"
    / "analytics-rule.schema.json"
)

METADATA_FILE = "analytic-rule.yaml"
README_FILE = "README.md"

TOTAL_PACKAGES = 0
TOTAL_ERRORS = 0
TOTAL_WARNINGS = 0

RULE_IDS = defaultdict(list)


# --------------------------------------------------
# Output helpers
# --------------------------------------------------

def info(message):
    print(f"[INFO] {message}")


def success(message):
    print(f"[PASS] {message}")


def error(message):
    global TOTAL_ERRORS
    TOTAL_ERRORS += 1
    print(f"[ERROR] {message}")


def warning(message):
    global TOTAL_WARNINGS
    TOTAL_WARNINGS += 1
    print(f"[WARNING] {message}")


# --------------------------------------------------
# YAML loading
# --------------------------------------------------

def load_yaml_file(file_path):
    try:
        with file_path.open("r", encoding="utf-8") as file:
            return yaml.safe_load(file)

    except yaml.YAMLError as exc:
        error(f"{file_path}: Invalid YAML syntax: {exc}")

    except OSError as exc:
        error(f"{file_path}: Unable to read file: {exc}")

    return None


# --------------------------------------------------
# JSON Schema loading and validation
# --------------------------------------------------

def load_schema():
    if not SCHEMA_FILE.is_file():
        error(f"Schema file not found: {SCHEMA_FILE}")
        return None

    try:
        import json

        with SCHEMA_FILE.open("r", encoding="utf-8") as file:
            schema = json.load(file)

        Draft202012Validator.check_schema(schema)

        success("Analytics rule JSON Schema loaded successfully")

        return schema

    except (ValueError, OSError) as exc:
        error(f"Unable to load schema: {exc}")

    except Exception as exc:
        error(f"Invalid JSON Schema: {exc}")

    return None


def validate_metadata(metadata, schema, package_path):

    if not isinstance(metadata, dict):
        error(f"{package_path}: Metadata must be a YAML object")
        return

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )

    validation_errors = sorted(
        validator.iter_errors(metadata),
        key=lambda item: list(item.absolute_path)
    )

    if validation_errors:
        for validation_error in validation_errors:
            field = ".".join(
                str(part)
                for part in validation_error.absolute_path
            ) or "root"

            error(
                f"{package_path}: "
                f"Field '{field}': {validation_error.message}"
            )
    else:
        success(f"{package_path}: Metadata schema validation passed")


# --------------------------------------------------
# Package file validation
# --------------------------------------------------

def validate_required_file(package_path, filename):

    file_path = package_path / filename

    if not file_path.is_file():
        error(f"{package_path}: Required file missing: {filename}")
        return False

    if file_path.stat().st_size == 0:
        error(f"{package_path}: File is empty: {filename}")
        return False

    success(f"{package_path.name}: {filename} exists and is not empty")

    return True


def validate_query_file(metadata, package_path):

    query_file = metadata.get("queryFile")

    if not isinstance(query_file, str) or not query_file.strip():
        error(f"{package_path}: Invalid or missing queryFile reference")
        return

    query_path = (package_path / query_file).resolve()

    # Prevent references outside the analytics rule package.
    try:
        query_path.relative_to(package_path.resolve())
    except ValueError:
        error(f"{package_path}: queryFile references a path outside the package")
        return

    if not query_path.is_file():
        error(f"{package_path}: Referenced KQL file not found: {query_file}")
        return

    try:
        query_content = query_path.read_text(encoding="utf-8")

        if not query_content.strip():
            error(f"{package_path}: KQL file is empty: {query_file}")
            return

        success(f"{package_path.name}: KQL file exists and is not empty")

    except OSError as exc:
        error(f"{package_path}: Unable to read KQL file: {exc}")


# --------------------------------------------------
# Duplicate rule ID detection
# --------------------------------------------------

def register_rule_id(metadata, package_path):

    rule_id = metadata.get("id")

    if isinstance(rule_id, str) and rule_id.strip():
        RULE_IDS[rule_id.lower()].append(package_path)


def validate_duplicate_rule_ids():

    duplicates_found = False

    for rule_id, packages in RULE_IDS.items():

        if len(packages) > 1:
            duplicates_found = True

            error(
                f"Duplicate analytics rule ID '{rule_id}' found in: "
                + ", ".join(str(path) for path in packages)
            )

    if not duplicates_found:
        success("Analytics rule ID uniqueness validation passed")


# --------------------------------------------------
# Analytics rule package validation
# --------------------------------------------------

def validate_package(package_path, schema):

    global TOTAL_PACKAGES

    TOTAL_PACKAGES += 1

    print("\n" + "=" * 65)
    info(f"Validating package: {package_path.name}")
    print("=" * 65)

    metadata_path = package_path / METADATA_FILE

    if not metadata_path.is_file():
        error(f"{package_path}: Missing {METADATA_FILE}")
        validate_required_file(package_path, README_FILE)
        return

    metadata = load_yaml_file(metadata_path)

    if metadata is None:
        validate_required_file(package_path, "query.kql")
        validate_required_file(package_path, README_FILE)
        return

    if not isinstance(metadata, dict):
        error(f"{metadata_path}: YAML content must be an object")
        validate_required_file(package_path, "query.kql")
        validate_required_file(package_path, README_FILE)
        return

    register_rule_id(metadata, package_path)

    validate_metadata(metadata, schema, package_path)

    validate_query_file(metadata, package_path)

    validate_required_file(package_path, README_FILE)


# --------------------------------------------------
# Main execution
# --------------------------------------------------

def main():

    print("\nWIPRO MDR - DETECTION-AS-CODE VALIDATION")
    print("=" * 65)

    info(f"Repository root: {REPOSITORY_ROOT}")

    if not ANALYTICS_RULES_DIR.is_dir():
        error(f"Analytics rules directory not found: {ANALYTICS_RULES_DIR}")
        return 1

    schema = load_schema()

    if schema is None:
        return 1

    packages = sorted(
        path
        for path in ANALYTICS_RULES_DIR.iterdir()
        if path.is_dir()
    )

    if not packages:
        error("No analytics rule packages found")
        return 1

    info(f"Discovered {len(packages)} analytics rule package(s)")

    for package_path in packages:
        validate_package(package_path, schema)

    validate_duplicate_rule_ids()

    # ----------------------------------------------
    # Validation summary
    # ----------------------------------------------

    print("\n" + "=" * 65)
    print("VALIDATION SUMMARY")
    print("=" * 65)

    print(f"Analytics packages : {TOTAL_PACKAGES}")
    print(f"Validation errors  : {TOTAL_ERRORS}")
    print(f"Warnings           : {TOTAL_WARNINGS}")

    if TOTAL_ERRORS == 0:
        success("ALL CONTENT VALIDATION CHECKS PASSED")
        return 0

    error("CONTENT VALIDATION FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
