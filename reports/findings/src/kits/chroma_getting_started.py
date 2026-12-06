"""Chroma "Getting Started", Python tab, built as the page prints it.

Page: https://docs.trychroma.com/docs/overview/getting-started (read 2026-11-29; the saved copy is
not published). Install step of the
page: `pip install chromadb`. The numbered comments below are the page's own steps.

Differences from the page, all of them listed here:
  (a) the documents and ids are the synthetic clinic notes in notes.json (the page uses two
      sample sentences about pineapple and oranges);
  (b) the query text is passed in by the run script (the page asks about hawaii);
  (c) after the page's last step, an INSPECTION block reads back what the collection holds
      and writes it to stored.json, because the page uses the in-memory client and the
      content is gone when the process ends. The inspection only reads.

Run by reports/findings/src/kit_run.py inside the kit's own environment, with the run
folder as working directory. No real personal data: the notes are generated.
"""
import json
import sys
from importlib.metadata import version

query_text = sys.argv[1]
notes = json.load(open("notes.json", encoding="utf-8"))

# 2. Create a Chroma Client
import chromadb
chroma_client = chromadb.Client()

# 3. Create a collection
collection = chroma_client.create_collection(name="my_collection")

# 4. Add some text documents to the collection
collection.add(
    ids=[n["id"] for n in notes],
    documents=[n["text"] for n in notes],
)

# 5. Query the collection
results = collection.query(
    query_texts=[query_text],  # Chroma will embed this for you
    n_results=2,  # how many results to return
)
print(results)

# ---- INSPECTION (not part of the page): read back what the collection holds ----------
got = collection.get()
settings = chroma_client.get_settings()
# what the class behind the telemetry setting does in the installed package (source read, not traffic)
try:
    import importlib
    import inspect
    impl = getattr(settings, "chroma_product_telemetry_impl", "")
    mod, cls = impl.rsplit(".", 1)
    capture_src = inspect.getsource(getattr(importlib.import_module(mod), cls).capture)
    capture_body = [ln.strip() for ln in capture_src.splitlines()
                    if ln.strip() and not ln.strip().startswith(("@", "def "))]
except Exception as exc:  # noqa: BLE001
    impl, capture_body = "", [f"could not read: {type(exc).__name__}"]
try:
    version("posthog")
    posthog_installed = True
except Exception:  # noqa: BLE001
    posthog_installed = False
out = {
    "count": collection.count(),
    "ids": got["ids"],
    "documents": got["documents"],
    "query_text": query_text,
    "query_result": {"ids": results["ids"], "documents": results["documents"], "distances": results["distances"]},
    "versions": {"python": sys.version.split()[0], "chromadb": version("chromadb"),
                 "onnxruntime": version("onnxruntime"), "numpy": version("numpy")},
    "client_settings": {"is_persistent": bool(getattr(settings, "is_persistent", None)),
                        "persist_directory": str(getattr(settings, "persist_directory", None)),
                        "anonymized_telemetry": getattr(settings, "anonymized_telemetry", None),
                        "product_telemetry_class": impl,
                        "product_telemetry_capture_method_body": capture_body,
                        "posthog_package_installed": posthog_installed},
}
json.dump(out, open("stored.json", "w", encoding="utf-8"))
