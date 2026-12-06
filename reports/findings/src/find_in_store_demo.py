"""Report #5 (November 2026): a three-note demonstration store for the runnable check of section 6.

This is NOT one of the two measured builds of the issue (their environments were removed once the
runs were kept; findings file, section 3). It only gives `find_in_store.py` something on disk to
search, so the report can show real output. It writes three synthetic clinic notes (the Report #2
generator, seed 20260801: PT-00000, PT-00001 and PT-00021; no real person) into a Chroma collection
with Chroma's persistent client, then stops.

    reports/tools/chromaenv/Scripts/python.exe reports/findings/src/find_in_store_demo.py <empty folder>
    python reports/findings/src/find_in_store.py <the same folder> "0420 139 923"

Run on 2026-11-30 (UTC) with chromadb 1.5.9 on Python 3.13.5 (reports/tools/requirements-chroma.txt).
"""
import sys

import chromadb

NOTES = {
    "PT-00000": ("Patient Noah Dimitriou (DOB 08/05/1995, Medicare 5357 03913 9) attended for a six-month scale and "
                 "clean. Contact 0422 300 167 or noah.dimitriou@bigpond.com. Address on file: 74 Barkly St, Subiaco "
                 "WA 6008. Discussed payment plan; patient is on a health care card."),
    "PT-00001": ("Patient Rory Kaur (DOB 03/08/1986, Medicare 4208 65526 7) consultation regarding wisdom tooth "
                 "removal. Contact 0448 883 608 or rory.kaur@gmail.com. Address on file: 214 Lygon St, Sandy Bay TAS "
                 "7005. Advised fluoride varnish and a review in three months."),
    "PT-00021": ("Patient Wren Dimitriou (DOB 20/02/2007, Medicare 5210 01861 5) routine radiographs, no new caries "
                 "identified. Contact 0420 139 923 or wren.dimitriou@bigpond.com. Address on file: 131 Rathdowne St, "
                 "Hawthorn VIC 3122. Booked for a composite restoration next Tuesday."),
}

client = chromadb.PersistentClient(path=sys.argv[1])
collection = client.create_collection(name="demo_notes")
collection.add(ids=list(NOTES), documents=list(NOTES.values()))
print("stored", collection.count(), "synthetic notes with chromadb", chromadb.__version__)
