import os
import uuid
import hashlib
from pathlib import Path
from collections import Counter
from statistics import median
from datetime import datetime

import pymupdf
import re

from flask import (
    Blueprint,
    render_template,
    request
)
from werkzeug.utils import secure_filename


integrity_bp = Blueprint("integrity", __name__)

BASE_DIR = Path(__file__).resolve().parent

UPLOAD_FOLDER = BASE_DIR / "integrity_uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)


def analyze_pdf_structure(document):

    structure = {
        "object_count": document.xref_length(),
        "page_details": [],
        "total_images": 0,
        "total_links": 0,
        "total_annotations": 0,
        "embedded_files": document.embfile_count(),
        "was_repaired": document.is_repaired
    }

    for page_number, page in enumerate(document):

        images = page.get_images(full=True)
        links = page.get_links()

        annotations = list(page.annots() or [])

        structure["total_images"] += len(images)
        structure["total_links"] += len(links)
        structure["total_annotations"] += len(annotations)

        structure["page_details"].append({
            "page": page_number + 1,
            "width": round(page.rect.width, 2),
            "height": round(page.rect.height, 2),
            "images": len(images),
            "links": len(links),
            "annotations": len(annotations)
        })

    return structure

def analyze_pdf_actions(document):

    findings = []

    # Inspect the PDF catalog for document-level actions
    try:
        catalog_xref = document.pdf_catalog()
        catalog = document.xref_object(catalog_xref)

        if re.search(r"/JavaScript\b", catalog):
            findings.append({
                "type": "JavaScript",
                "location": "Document catalog",
                "risk": "High",
                "description": "JavaScript reference detected."
            })

        if re.search(r"/OpenAction\b", catalog):
            findings.append({
                "type": "Open Action",
                "location": "Document catalog",
                "risk": "Medium",
                "description": "An action may execute when the PDF opens."
            })

    except Exception:
        pass

    # Inspect individual PDF objects for suspicious actions
    for xref in range(1, document.xref_length()):

        try:
            obj = document.xref_object(xref)

            patterns = [
                (r"/JavaScript\b", "JavaScript", "High"),
                (r"/Launch\b", "Launch Action", "High"),
                (r"/URI\b", "URI Action", "Medium"),
                (r"/OpenAction\b", "Open Action", "Medium"),
                (r"/AA\b", "Additional Action", "Medium")
            ]

            for pattern, action_type, risk in patterns:

                if re.search(pattern, obj):
                    findings.append({
                        "type": action_type,
                        "location": f"PDF object {xref}",
                        "risk": risk,
                        "description": f"{action_type} reference detected."
                    })

        except Exception:
            continue

    return {
        "findings": findings,
        "finding_count": len(findings)
    }

def analyze_font_formatting(document):

    all_spans = []
    font_counts = Counter()
    size_counts = Counter()

    # Extract text formatting from every page
    for page_number, page in enumerate(document):

        page_data = page.get_text("dict")

        for block in page_data["blocks"]:

            if "lines" not in block:
                continue

            for line in block["lines"]:

                for span in line["spans"]:

                    text = span["text"].strip()

                    if not text:
                        continue

                    font = span["font"]
                    size = round(span["size"], 2)
                    flags = span["flags"]

                    font_counts[font] += 1
                    size_counts[size] += 1

                    all_spans.append({
                        "page": page_number + 1,
                        "text": text[:100],
                        "font": font,
                        "size": size,
                        "flags": flags
                    })

    anomalies = []

    if not all_spans:
        return {
            "total_text_spans": 0,
            "font_summary": [],
            "size_summary": [],
            "anomalies": [],
            "anomaly_count": 0
        }

    # Identify the most commonly used font
    common_font = font_counts.most_common(1)[0][0]

    # Calculate typical font size
    typical_size = median(
        [span["size"] for span in all_spans]
    )

    # Identify unusual font and size combinations
    for span in all_spans:

        reasons = []

        # Flag a font used only once when another
        # font is dominant in the document
        if (
            span["font"] != common_font
            and font_counts[span["font"]] == 1
        ):
            reasons.append("Rare font used only once")

        # Flag unusually different font sizes
        if (
            typical_size > 0
            and abs(span["size"] - typical_size)
            > max(typical_size * 0.5, 4)
        ):
            reasons.append("Unusual font size")

        if reasons:

            anomalies.append({
                "page": span["page"],
                "text": span["text"],
                "font": span["font"],
                "size": span["size"],
                "reasons": reasons
            })

    return {
        "total_text_spans": len(all_spans),

        "font_summary": [
            {
                "font": font,
                "count": count
            }
            for font, count in font_counts.most_common()
        ],

        "size_summary": [
            {
                "size": size,
                "count": count
            }
            for size, count in size_counts.most_common()
        ],

        "anomalies": anomalies,
        "anomaly_count": len(anomalies)
    }


def analyze_text_overlays(document):

    findings = []
    duplicate_count = 0
    overlap_count = 0

    for page_number, page in enumerate(document):

        page_data = page.get_text("dict")
        spans = []

        for block in page_data["blocks"]:

            if "lines" not in block:
                continue

            for line in block["lines"]:
                for span in line["spans"]:

                    text = span["text"].strip()

                    if not text:
                        continue

                    rect = pymupdf.Rect(span["bbox"])

                    if rect.is_empty or rect.is_infinite:
                        continue

                    spans.append({
                        "text": text,
                        "rect": rect
                    })

        # Compare text spans on the same page
        for i in range(len(spans)):

            for j in range(i + 1, len(spans)):

                first = spans[i]
                second = spans[j]

                intersection = first["rect"] & second["rect"]

                if intersection.is_empty:
                    continue

                first_area = first["rect"].get_area()
                second_area = second["rect"].get_area()

                smaller_area = min(first_area, second_area)

                if smaller_area <= 0:
                    continue

                overlap_ratio = (
                    intersection.get_area() / smaller_area
                )

                if overlap_ratio >= 0.8:

                    if first["text"].casefold() == second["text"].casefold():

                        duplicate_count += 1
                        finding_type = "Duplicate Text"

                        description = (
                            "Similar text appears more than once "
                            "at nearly the same position."
                        )

                    else:

                        overlap_count += 1
                        finding_type = "Overlapping Text"

                        description = (
                            "Two different text spans occupy "
                            "substantially overlapping positions."
                        )

                    findings.append({
                        "page": page_number + 1,
                        "type": finding_type,
                        "text_1": first["text"][:100],
                        "text_2": second["text"][:100],
                        "overlap": round(overlap_ratio * 100, 2),
                        "description": description
                    })

                    if len(findings) >= 100:
                        break

            if len(findings) >= 100:
                break

        if len(findings) >= 100:
            break

    return {
        "findings": findings,
        "finding_count": len(findings),
        "duplicate_count": duplicate_count,
        "overlap_count": overlap_count
    }


def analyze_image_forensics(document):

    images = []
    image_hashes = {}
    duplicate_count = 0

    for page_number, page in enumerate(document):

        for image_info in page.get_images(full=True):

            xref = image_info[0]

            try:
                extracted = document.extract_image(xref)

                image_bytes = extracted["image"]
                image_hash = hashlib.sha256(image_bytes).hexdigest()

                image_data = {
                    "page": page_number + 1,
                    "xref": xref,
                    "width": extracted.get("width", 0),
                    "height": extracted.get("height", 0),
                    "format": extracted.get("ext", "unknown"),
                    "size": len(image_bytes),
                    "hash": image_hash
                }

                if image_hash in image_hashes:
                    image_data["duplicate"] = True
                    image_data["duplicate_of"] = image_hashes[image_hash]
                    duplicate_count += 1
                else:
                    image_data["duplicate"] = False
                    image_data["duplicate_of"] = None
                    image_hashes[image_hash] = (
                        f"Page {page_number + 1}, Object {xref}"
                    )

                images.append(image_data)

            except Exception:
                continue

    return {
        "images": images,
        "total_images": len(images),
        "unique_images": len(image_hashes),
        "duplicate_count": duplicate_count
    }


def analyze_embedded_attachments(document):

    attachments = []

    risky_extensions = {
        ".exe", ".dll", ".bat", ".cmd",
        ".ps1", ".vbs", ".js", ".scr",
        ".jar", ".msi", ".com"
    }

    for index in range(document.embfile_count()):

        try:
            info = document.embfile_info(index)

            filename = (
                info.get("ufilename")
                or info.get("filename")
                or f"attachment_{index + 1}"
            )

            extension = os.path.splitext(filename)[1].lower()

            attachments.append({
                "filename": filename,
                "extension": extension or "No extension",
                "size": info.get("size", info.get("length", 0)),
                "description": info.get("desc", ""),
                "potentially_risky": extension in risky_extensions
            })

        except Exception:
            continue

    return {
        "attachments": attachments,
        "total_attachments": len(attachments),
        "risky_count": sum(
            1 for item in attachments
            if item["potentially_risky"]
        )
    }


def parse_pdf_date(value):

    if not value:
        return None

    try:
        cleaned = value.replace("D:", "")
        match = re.match(r"^(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?", cleaned)

        if not match:
            return None

        parts = [int(part or 1) for part in match.groups()[:3]]
        parts += [int(part or 0) for part in match.groups()[3:]]

        return datetime(*parts)

    except (ValueError, TypeError):
        return None


def analyze_metadata_and_revisions(document, filepath):

    metadata = document.metadata or {}
    findings = []

    creation_date = metadata.get("creationDate")
    modification_date = metadata.get("modDate")

    parsed_creation = parse_pdf_date(creation_date)
    parsed_modification = parse_pdf_date(modification_date)

    missing_fields = []

    for field in ["author", "title", "creator", "producer"]:
        if not metadata.get(field):
            missing_fields.append(field)

    if missing_fields:
        findings.append({
            "type": "Missing Metadata",
            "description": (
                "Metadata fields are empty: "
                + ", ".join(missing_fields)
            )
        })

    if creation_date and not parsed_creation:
        findings.append({
            "type": "Unrecognized Creation Date",
            "description": "The creation date could not be interpreted."
        })

    if modification_date and not parsed_modification:
        findings.append({
            "type": "Unrecognized Modification Date",
            "description": "The modification date could not be interpreted."
        })

    if (
        parsed_creation
        and parsed_modification
        and parsed_modification < parsed_creation
    ):
        findings.append({
            "type": "Date Inconsistency",
            "description": (
                "The modification date is earlier than the creation date."
            )
        })

    # Inspect PDF bytes for incremental update indicators
    with open(filepath, "rb") as pdf_file:
        pdf_bytes = pdf_file.read()

    startxref_matches = re.findall(
        rb"startxref\s+\d+",
        pdf_bytes
    )

    prev_matches = re.findall(
        rb"/Prev\s+\d+",
        pdf_bytes
    )

    revision_indicators = max(
        len(startxref_matches) - 1,
        len(prev_matches)
    )

    if revision_indicators > 0:
        findings.append({
            "type": "Incremental Update Indicators",
            "description": (
                f"Found {revision_indicators} possible previous "
                "cross-reference section(s)."
            )
        })

    header_match = re.search(
        rb"%PDF-(\d\.\d)",
        pdf_bytes[:1024]
    )

    pdf_version = (
        header_match.group(1).decode("ascii")
        if header_match else "Unknown"
    )

    return {
        "pdf_version": pdf_version,
        "creation_date": creation_date or "Not available",
        "modification_date": modification_date or "Not available",
        "missing_metadata": missing_fields,
        "revision_indicators": revision_indicators,
        "findings": findings,
        "finding_count": len(findings)
    }


@integrity_bp.route("/integrity", methods=["GET", "POST"])
def integrity_home():

    if request.method == "POST":

        if request.content_length and request.content_length > 25 * 1024 * 1024:
            return render_template(
                "integrity.html",
                error="File too large. Maximum upload size is 25 MB."
            )

        pdf = request.files.get("pdf")

        if not pdf or not pdf.filename:
            return render_template(
                "integrity.html",
                error="Please select a PDF file."
            )

        if not pdf.filename.lower().endswith(".pdf"):
            return render_template(
                "integrity.html",
                error="Only PDF files are supported."
            )

        filename = secure_filename(
            f"{uuid.uuid4().hex}.pdf"
        )

        filepath = UPLOAD_FOLDER / filename

        pdf.save(filepath)

        try:
            with pymupdf.open(filepath) as document:

                if not document.is_pdf:
                    raise ValueError("Invalid PDF")

                if document.is_encrypted:
                    raise ValueError("Encrypted PDF")

                if len(document) == 0:
                    raise ValueError("Empty PDF")

                metadata = document.metadata
                structure = analyze_pdf_structure(document)
                font_analysis = analyze_font_formatting(document)
                action_analysis = analyze_pdf_actions(document)
                text_analysis = analyze_text_overlays(document)
                image_analysis = analyze_image_forensics(document)
                attachment_analysis = analyze_embedded_attachments(document)
                metadata_revision_analysis = analyze_metadata_and_revisions(
                    document, filepath
                )

                report = {
                    "metadata_revision_analysis": metadata_revision_analysis,
                    "image_analysis": image_analysis,
                    "attachment_analysis": attachment_analysis,
                    "text_analysis": text_analysis,
                    "action_analysis": action_analysis,
                    "font_analysis": font_analysis,
                    "structure": structure,
                    "filename": secure_filename(pdf.filename),
                    "page_count": len(document),
                    "file_size": os.path.getsize(filepath),
                    "metadata": metadata,
                    "encrypted": document.is_encrypted,
                    "has_annotations": any(
                        page.annots() is not None
                        for page in document
                    )
                }

        except Exception:
            filepath.unlink(missing_ok=True)

            return render_template(
                "integrity.html",
                error="Unable to analyze this PDF. "
                      "It may be invalid, encrypted, or corrupted."
            )
        
        finally:
            filepath.unlink(missing_ok=True)
        
        return render_template(
            "integrity.html",
            report=report
        )

    return render_template("integrity.html")
