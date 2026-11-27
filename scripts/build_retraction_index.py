"""Build the compact (<500 KB) bundled offline retraction index at data/retraction_index.db.

Includes indexed (doi) AND (title_norm, first_author_norm) columns so air-gapped offline
resolution works identically to live Crossref/OpenAlex oracles (SPEC.md §8.1).
Rebuilds atomically via temp file + os.replace() so concurrent readers never see a partial DB.
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from litsentinel.integrity.oracles import upsert_retraction_records

CURATED_RETRACTIONS: list[dict[str, Any]] = [
    # Sandbox Scenario 1 & 2 centerpiece target (air-gapped offline + online parity; synthetic 99999-z suffix)
    {
        "doi": "10.1038/s41591-024-99999-z",
        "title": "Synthetic Radiology Pretraining for Rapid Triage",
        "first_author": "R. Patel",
        "year": 2024,
        "status": "RETRACTED",
        "retraction_date": "2026-10-14",
        "retraction_reason": "Duplicated control cohort images and fabricated validation splits",
    },
    # Well-known historical real-world retracted papers across ML, medicine, physics, and biology
    {
        "doi": "10.1016/s0140-6736(97)11096-0",
        "title": "Ileal-lymphoid-nodular hyperplasia, non-specific colitis, and pervasive developmental disorder in children",
        "first_author": "A. J. Wakefield",
        "year": 1998,
        "status": "RETRACTED",
        "retraction_date": "2010-02-02",
        "retraction_reason": "Ethical violations and falsified clinical records",
    },
    {
        "doi": "10.1016/s0140-6736(20)31180-6",
        "title": "Hydroxychloroquine or chloroquine with or without a macrolide for treatment of COVID-19: a multinational registry analysis",
        "first_author": "Mandeep R. Mehra",
        "year": 2020,
        "status": "RETRACTED",
        "retraction_date": "2020-06-04",
        "retraction_reason": "Unverifiable third-party hospital registry data (Surgisphere)",
    },
    {
        "doi": "10.1056/nejmoa2007621",
        "title": "Cardiovascular Disease, Drug Therapy, and Mortality in Covid-19",
        "first_author": "Mandeep R. Mehra",
        "year": 2020,
        "status": "RETRACTED",
        "retraction_date": "2020-06-04",
        "retraction_reason": "Primary data sources could not be audited",
    },
    {
        "doi": "10.1038/s41586-020-2801-z",
        "title": "Room-temperature superconductivity in a carbonaceous sulfur hydride",
        "first_author": "Elliot Snider",
        "year": 2020,
        "status": "RETRACTED",
        "retraction_date": "2022-09-26",
        "retraction_reason": "Unvalidated background subtraction in magnetic susceptibility data",
    },
    {
        "doi": "10.1038/s41586-023-05742-0",
        "title": "Evidence of near-ambient superconductivity in a N-doped lutetium hydride",
        "first_author": "Nathan Dasenbrock-Gammon",
        "year": 2023,
        "status": "RETRACTED",
        "retraction_date": "2023-11-07",
        "retraction_reason": "Resistance measurements and sample composition could not be verified",
    },
    {
        "doi": "10.1038/nature12968",
        "title": "Stimulus-triggered fate conversion of somatic cells into pluripotency",
        "first_author": "Haruko Obokata",
        "year": 2014,
        "status": "RETRACTED",
        "retraction_date": "2014-07-02",
        "retraction_reason": "Image manipulation and inability to reproduce STAP cell results",
    },
    {
        "doi": "10.1038/nature04533",
        "title": "A specific amyloid-beta protein assembly in the brain impairs memory",
        "first_author": "Sylvain Lesné",
        "year": 2006,
        "status": "RETRACTED",
        "retraction_date": "2024-06-24",
        "retraction_reason": "Excessive image manipulation in Western blot figures",
    },
    {
        "doi": "10.1126/science.1066171",
        "title": "Self-assembled monolayer organic field-effect transistors",
        "first_author": "Jan Hendrik Schön",
        "year": 2001,
        "status": "RETRACTED",
        "retraction_date": "2002-11-01",
        "retraction_reason": "Fabricated and duplicated experimental measurement curves",
    },
    {
        "doi": "10.1126/science.1200972",
        "title": "Coping with Chaos: How Disordered Contexts Promote Stereotyping and Discrimination",
        "first_author": "Diederik A. Stapel",
        "year": 2011,
        "status": "RETRACTED",
        "retraction_date": "2011-12-02",
        "retraction_reason": "Fabricated survey data",
    },
    {
        "doi": "10.1126/science.1256151",
        "title": "When contact changes minds: An experiment on transmission of support for gay equality",
        "first_author": "Michael J. LaCour",
        "year": 2014,
        "status": "RETRACTED",
        "retraction_date": "2015-05-28",
        "retraction_reason": "Misrepresentation of survey methodology and fabricated response data",
    },
    {
        "doi": "10.1126/science.1094515",
        "title": "Evidence of a Pluripotent Human Embryonic Stem Cell Line Derived from a Cloned Blastocyst",
        "first_author": "Woo Suk Hwang",
        "year": 2004,
        "status": "RETRACTED",
        "retraction_date": "2006-01-20",
        "retraction_reason": "Fabricated DNA fingerprinting and cell line provenance",
    },
    {
        "doi": "10.1038/nm1491",
        "title": "Genomic signatures to guide the use of chemotherapeutics",
        "first_author": "Anil Potti",
        "year": 2006,
        "status": "RETRACTED",
        "retraction_date": "2011-01-07",
        "retraction_reason": "Unreproducible microarray predictors and sample mislabeling",
    },
    {
        "doi": "10.1073/pnas.1209746109",
        "title": "Signing at the beginning makes ethics salient and decreases dishonest self-reports in comparison to signing at the end",
        "first_author": "Lisa L. Shu",
        "year": 2012,
        "status": "RETRACTED",
        "retraction_date": "2021-09-13",
        "retraction_reason": "Anomalies indicating data tampering in field experiment dataset",
    },
    {
        "doi": "10.1016/j.cognition.2002.07.001",
        "title": "Rule learning by cotton-top tamarins",
        "first_author": "Marc D. Hauser",
        "year": 2002,
        "status": "RETRACTED",
        "retraction_date": "2010-08-20",
        "retraction_reason": "Raw coding data did not support reported findings",
    },
    # Synthetic EoC & Correction demo records strictly under Crossref's reserved test prefix (10.5555/...)
    {
        "doi": "10.5555/litsentinel-eoc-2020",
        "title": "Automated deep learning classification of chest radiographs with synthetic augmentation",
        "first_author": "K. Verma",
        "year": 2020,
        "status": "EXPRESSION_OF_CONCERN",
        "retraction_date": "2024-03-18",
        "retraction_reason": "Concerns regarding train/test patient leakage in benchmark cohorts",
    },
    {
        "doi": "10.5555/litsentinel-corr-2022",
        "title": "Zero-Shot Clinical Reasoning Benchmarks via Uncurated Web Scrapes",
        "first_author": "D. Mercer",
        "year": 2022,
        "status": "CORRECTION",
        "retraction_date": "2025-01-11",
        "retraction_reason": "Published erratum correcting benchmark contamination in Table 3",
    },
]


def build_index(db_path: Path) -> int:
    """Atomically build data/retraction_index.db via temp file + os.replace()."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = db_path.with_name(f".{db_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        count = upsert_retraction_records(tmp_path, CURATED_RETRACTIONS)
        os.replace(tmp_path, db_path)
        return count
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    out = root / "data" / "retraction_index.db"
    n = build_index(out)
    print(f"Built {out.relative_to(root).as_posix()} with {n} indexed records ({out.stat().st_size} bytes)")
