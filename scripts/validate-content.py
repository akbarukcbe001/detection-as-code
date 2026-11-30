#!/usr/bin/env python3

"""
Wipro MDR - Detection-as-Code Content Validator

Validates Microsoft Sentinel analytics rule packages before deployment.

Checks:
1. YAML syntax and parsing
2. JSON Schema compliance
3. Analytics rule ID uniqueness
4. KQL file existence and non-empty content
5. README existence and non-empty content
6. Query file path safety

Execution:
    py scripts/validate-content.py

Dependencies:
    py -m pip install -r requirements.txt
"""

import json
import sys
import hashlib

from collections import defaultdict
from pathlib import Path

import yaml

from jsonschema import Draft202012Validator, FormatChecker


# ============================================================
# CONFIGURATION
# ============================================================

ROOT_DIR = Path(__file__).resolve().parent.parent

ANALYTICS_RULES_DIR = (
    ROOT_DIR / "sentinel-content" / "analytics-rules"
)

SCHEMA_FILE = (
    ROOT_DIR / "deployment" / "schemas" / "analytics-rule.schema.json"
)

METADATA_FILE = "analytic-rule.yaml"
README_FILE = "README.md"


# ============================================================
# VALIDATION COUNTERS
# ============================================================

TOTAL_PACKAGES = 0
ERRORS = 0
WARNINGS = 0

# Duplicate detection registries
RULE_IDS = defaultdict(list)
RULE_NAMES = defaultdict(list)
QUERY_HASHES = defaultdict(list)


# ============================================================
# LOGGING
# ============================================================

def log_info(message):
    print(f"[INFO] {message}")


def log_pass(message):
    print(f"[PASS] {message}")


def log_warning(message):
    global WARNINGS
    WARNINGS += 1
    print(f"[WARNING] {message}")


def log_error(message):
    global ERRORS
    ERRORS += 1
    print(f"[ERROR] {message}")


# ============================================================
# YAML LOADING
# ============================================================

def load_yaml_file(file_path):
    """
    Load and parse a YAML file.
    Returns parsed content or None if loading fails.
    """

    try:
        with file_path.open("r", encoding="utf-8") as file:
            return yaml.safe_load(file)

    except yaml.YAMLError as error:
        log_error(f"{file_path}: Invalid YAML syntax: {error}")

    except OSError as error:
        log_error(f"{file_path}: Unable to read file: {error}")

    return None


# ============================================================
# JSON SCHEMA LOADING
# ============================================================

def load_schema():
    """
    Load and validate the JSON Schema definition.
    """

    if not SCHEMA_FILE.exists():
        log_error(f"Schema file not found: {SCHEMA_FILE}")
        return None

    try:
        with SCHEMA_FILE.open("r", encoding="utf-8") as file:
            schema = json.load(file)

        Draft202012Validator.check_schema(schema)

        log_pass("JSON Schema loaded successfully")
        return schema

    except (json.JSONDecodeError, OSError, ValueError) as error:
        log_error(f"Unable to load JSON Schema: {error}")

    except Exception as error:
        log_error(f"Invalid JSON Schema: {error}")

    return None


# ============================================================
# METADATA VALIDATION
# ============================================================

def validate_metadata(metadata, schema, package_path):
    """
    Validate analytics rule metadata against JSON Schema.
    """

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )

    validation_errors = sorted(
        validator.iter_errors(metadata),
        key=lambda error: list(error.path)
    )

    if validation_errors:
        for error in validation_errors:
            field = ".".join(str(item) for item in error.path)

            if not field:
                field = "metadata"

            log_error(
                f"{package_path}: Schema validation failed "
                f"[{field}]: {error.message}"
            )

        return False

    log_pass(
        f"{package_path.name}: Metadata schema validation passed"
    )

    return True


# ============================================================
# REQUIRED FILE VALIDATION
# ============================================================

def validate_required_file(package_path, filename):
    """
    Check whether a required package file exists and is non-empty.
    """

    file_path = package_path / filename

    if not file_path.is_file():
        log_error(
            f"{package_path}: Required file missing: {filename}"
        )
        return False

    try:
        if file_path.stat().st_size == 0:
            log_error(
                f"{package_path}: Required file is empty: {filename}"
            )
            return False

    except OSError as error:
        log_error(
            f"{package_path}: Unable to inspect {filename}: {error}"
        )
        return False

    log_pass(
        f"{package_path.name}: {filename} exists and is non-empty"
    )

    return True


# ============================================================
# QUERY FILE VALIDATION
# ============================================================

def validate_query_file(package_path, metadata):
    """
    Validate the query file referenced by queryFile.

    Ensures:
    - queryFile is defined
    - File path stays within the package directory
    - File exists
    - File is non-empty
    """

    query_filename = metadata.get("queryFile")

    if not isinstance(query_filename, str) or not query_filename.strip():
        log_error(
            f"{package_path}: Missing or invalid queryFile in metadata"
        )
        return False

    package_root = package_path.resolve()
    query_path = (package_path / query_filename).resolve()

    # Prevent paths from escaping the package directory.
    try:
        query_path.relative_to(package_root)

    except ValueError:
        log_error(
            f"{package_path}: Unsafe queryFile path: {query_filename}"
        )
        return False

    if not query_path.is_file():
        log_error(
            f"{package_path}: Query file not found: {query_filename}"
        )
        return False

    try:
        if query_path.stat().st_size == 0:
            log_error(
                f"{package_path}: Query file is empty: {query_filename}"
            )
            return False

    except OSError as error:
        log_error(
            f"{package_path}: Unable to inspect query file: {error}"
        )
        return False

    log_pass(
        f"{package_path.name}: Query file exists and is non-empty"
    )

    # Register KQL content fingerprint for duplicate detection.
    register_query_hash(package_path, query_path)

    return True


# ============================================================
# ANALYTICS RULE ID UNIQUENESS
# ============================================================

def register_rule_id(metadata, package_path):
    """
    Register analytics rule IDs for duplicate detection.
    """

    rule_id = metadata.get("id")

    if isinstance(rule_id, str) and rule_id.strip():
        RULE_IDS[rule_id.strip().lower()].append(package_path)


def validate_duplicate_rule_ids():
    """
    Detect duplicate analytics rule IDs across packages.
    """

    duplicate_found = False

    for rule_id, package_paths in RULE_IDS.items():

        if len(package_paths) > 1:
            duplicate_found = True

            locations = ", ".join(
                str(path) for path in package_paths
            )

            log_error(
                f"Duplicate analytics rule ID '{rule_id}' "
                f"found in: {locations}"
            )

    if not duplicate_found:
        log_pass("Analytics rule ID uniqueness validation passed")

def validate_duplicate_rule_names():
    """
    Detect duplicate analytics rule names across packages.
    """

    duplicate_found = False

    for rule_name, package_paths in RULE_NAMES.items():

        if len(package_paths) > 1:
            duplicate_found = True

            locations = ", ".join(
                str(path) for path in package_paths
            )

            log_error(
                f"Duplicate analytics rule name '{rule_name}' "
                f"found in: {locations}"
            )

    if not duplicate_found:
        log_pass("Analytics rule name uniqueness validation passed")


  def validate_duplicate_kql_queries():
      """
      Detect identical KQL query content across packages.

      Identical queries generate warnings rather than errors.
      """

      duplicate_found = False

      for query_hash, query_locations in QUERY_HASHES.items():

          if len(query_locations) > 1:
              duplicate_found = True
 
              locations = ", ".join(
                  str(package_path)
                  for package_path, query_path in query_locations
              )

              log_warning(
                  f"Identical KQL query detected "
                  f"(SHA-256: {query_hash[:12]}): {locations}"
              )

      if not duplicate_found:
          log_pass("KQL content uniqueness validation passed")

 def register_rule_name(metadata, package_path):
     """
     Register analytics rule names for duplicate detection.

     Names are compared case-insensitively, with repeated
     whitespace normalised.
     """

     rule_name = metadata.get("name")

     if isinstance(rule_name, str) and rule_name.strip():
         normalized_name = " ".join(rule_name.split()).casefold()

         RULE_NAMES[normalized_name].append(package_path)


 def register_query_hash(package_path, query_path):
     """
     Register a SHA-256 fingerprint of KQL content.

     Normalises line endings and trailing whitespace before
     calculating the fingerprint.
     """

     try:
         query_content = query_path.read_text(encoding="utf-8")

         normalized_query = "\n".join(
             line.rstrip()
             for line in query_content.replace(
                 "\r\n", "\n"
             ).replace("\r", "\n").splitlines()
         ).strip()

         if not normalized_query:
             log_error(
                 f"{package_path}: KQL query contains only whitespace"
             )
             return

         query_hash = hashlib.sha256(
             normalized_query.encode("utf-8")
         ).hexdigest()

         QUERY_HASHES[query_hash].append(
             (package_path, query_path)
         )

     except OSError as error:
        log_error(
            f"{package_path}: Unable to read KQL query: {error}"
        )


# ============================================================
# PACKAGE VALIDATION
# ============================================================

def validate_package(package_path, schema):
    """
    Validate one analytics rule package.
    """

    global TOTAL_PACKAGES

    TOTAL_PACKAGES += 1

    print("\n" + "=" * 65)
    log_info(f"Validating package: {package_path.name}")
    print("=" * 65)

    metadata_path = package_path / METADATA_FILE

    # Check metadata file.
    if not metadata_path.is_file():
        log_error(
            f"{package_path}: Missing {METADATA_FILE}"
        )

        validate_required_file(package_path, README_FILE)
        return

    # Load YAML metadata.
    metadata = load_yaml_file(metadata_path)

    if metadata is None:
        log_error(
            f"{package_path}: Metadata YAML could not be loaded"
        )
        validate_required_file(package_path, README_FILE)
        return

    if not isinstance(metadata, dict):
        log_error(
            f"{package_path}: Metadata must contain a YAML mapping"
        )
        validate_required_file(package_path, README_FILE)
        return

    # Register rule ID.
    register_rule_id(metadata, package_path)

    # Register rule name.
    register_rule_name(metadata, package_path)

    # Validate metadata against schema.
    validate_metadata(metadata, schema, package_path)

    # Validate query file.
    validate_query_file(package_path, metadata)

    # Validate README.
    validate_required_file(package_path, README_FILE)


# ============================================================
# MAIN EXECUTION
# ============================================================

def main():

    print("\n" + "=" * 65)
    print("WIPRO MDR - DETECTION-AS-CODE CONTENT VALIDATOR")
    print("=" * 65)

    # Verify analytics rules directory.
    if not ANALYTICS_RULES_DIR.is_dir():
        log_error(
            f"Analytics rules directory not found: "
            f"{ANALYTICS_RULES_DIR}"
        )
        return 1

    # Load JSON Schema.
    schema = load_schema()

    if schema is None:
        return 1

    # Discover packages.
    # Completely empty placeholder directories are skipped.
    packages = sorted(
        path
        for path in ANALYTICS_RULES_DIR.iterdir()
        if path.is_dir()
        and (path / METADATA_FILE).is_file()
    )

    if not packages:
        log_warning("No analytics rule packages found.")

    else:
        for package_path in packages:
            validate_package(package_path, schema)

    # Check duplicate rule IDs across all packages.
    validate_duplicate_rule_ids()
    validate_duplicate_rule_names()
    validate_duplicate_kql_queries()

    # Print validation summary.
    print("\n" + "=" * 65)
    print("VALIDATION SUMMARY")
    print("=" * 65)

    print(f"Analytics packages : {TOTAL_PACKAGES}")
    print(f"Validation errors  : {ERRORS}")
    print(f"Warnings           : {WARNINGS}")

    print("=" * 65)

    if ERRORS > 0:
        print("[ERROR] CONTENT VALIDATION FAILED")
        return 1

    print("[PASS] CONTENT VALIDATION SUCCESSFUL")
    return 0


# ============================================================
# SCRIPT ENTRY POINT
# ============================================================

if __name__ == "__main__":
    sys.exit(main())
