
import os
import uuid
from pathlib import Path

import pymupdf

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

@integrity_bp.route("/integrity", methods=["GET", "POST"])
def integrity_home():

    if request.method == "POST":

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

                report = {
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

        return render_template(
            "integrity.html",
            report=report
        )

    return render_template("integrity.html")
