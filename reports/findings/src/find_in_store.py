"""Report #5 (November 2026), the runnable check of section 6.

Search every file under a folder for one exact text, for example the phone number of a
customer you know is in your records and are authorised to look for. Standard library only,
any Python 3.9+.

    python find_in_store.py <folder your agent's store writes to> "<the text to look for>"

It looks for the text as you typed it and with the spaces removed, as UTF-8 bytes. A hit shows
that this copy holds the value in readable form. No hit shows only that these exact bytes are
not in the files that were searched: the value may be written another way, compressed or
encoded, held by a hosted service, or sit in a log, a backup or another copy this folder does
not contain. A folder that does not exist, or a path that is a file, is an error (exit code 1)
and not a zero result. Each file is read into memory whole, so point it at a store, not at a
whole disk.
"""
import pathlib
import sys

if len(sys.argv) != 3 or not sys.argv[2].strip():
    sys.exit('Usage: python find_in_store.py <folder> "<text to look for>"')
folder, needle = pathlib.Path(sys.argv[1]), sys.argv[2]
if not folder.exists():
    sys.exit(f"Error: {folder} does not exist. Nothing was searched.")
if not folder.is_dir():
    sys.exit(f"Error: {folder} is a file, not a folder. Nothing was searched.")
forms = sorted({needle, needle.replace(" ", "")})
hits = searched = unread = 0
for path in sorted(folder.rglob("*")):
    if not path.is_file():
        continue
    try:
        data = path.read_bytes()
    except OSError as error:
        unread += 1
        print(f"NOT READ: {path.relative_to(folder)} ({error.strerror})")
        continue
    searched += 1
    for form in forms:
        count = data.count(form.encode("utf-8"))
        if count:
            hits += count
            print(f"FOUND {count} time(s): {form!r} in {path.relative_to(folder)} ({len(data):,} bytes)")
if searched == 0:
    print("No files searched.")
else:
    print(f"{hits} hit(s) for {forms} in {searched} file(s) searched")
if unread:
    print(f"{unread} file(s) could not be read and were not searched.")
