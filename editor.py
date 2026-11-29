from flask import Blueprint, render_template, request, send_file, abort
from io import BytesIO
import os
import uuid
from pathlib import Path

import fitz
from flask import Blueprint, render_template, request
from werkzeug.utils import secure_filename

editor_bp = Blueprint("editor", __name__)

UPLOAD_FOLDER = Path(__file__).resolve().parent / "editor_uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)


@editor_bp.route("/editor", methods=["GET", "POST"])
def pdf_editor():
    if request.method == "POST":
        pdf = request.files.get("pdf")

        if not pdf or not pdf.filename:
            return render_template(
                "editor.html",
                error="Please select a PDF file."
            )

        if not pdf.filename.lower().endswith(".pdf"):
            return render_template(
                "editor.html",
                error="Please upload a PDF file."
            )

        filename = f"{uuid.uuid4().hex}.pdf"
        filepath = UPLOAD_FOLDER / secure_filename(filename)

        pdf.save(filepath)

        
        try:
            with fitz.open(filepath) as document:
                if document.is_encrypted or len(document) == 0:
                    raise ValueError("Unsupported or empty PDF.")

                page_count = len(document)

        except Exception:
            filepath.unlink(missing_ok=True)
            return render_template(
                "editor.html",
                error="This PDF is invalid, empty, or password-protected."
            )

        return render_template(
            "editor.html",
            uploaded_filename=filename,
            page_count=page_count
        )

    return render_template("editor.html")

@editor_bp.route("/editor/preview/<filename>")
def preview_pdf(filename):
    if Path(filename).name != filename:
        abort(404)

    filepath = UPLOAD_FOLDER / filename

    if not filepath.is_file():
        abort(404)

    try:
        with fitz.open(filepath) as document:
            if len(document) == 0:
                abort(400)

            page = document[0]
            pixmap = page.get_pixmap(
                matrix=fitz.Matrix(1.5, 1.5),
                alpha=False
            )
            image_data = pixmap.tobytes("png")

        return send_file(
            BytesIO(image_data),
            mimetype="image/png"
        )

    except Exception:
        abort(400)