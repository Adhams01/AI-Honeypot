"""Execute the analysis notebooks in place so outputs are embedded for submission.

  python notebooks/run_notebooks.py

Requires the dev extras (nbclient, ipykernel) and a trained model:
  pip install -r requirements-dev.txt
  python run_demo.py prep
"""
import glob
import os

import nbformat
from nbclient import NotebookClient

here = os.path.dirname(os.path.abspath(__file__))
for path in sorted(glob.glob(os.path.join(here, "0*.ipynb"))):
    nb = nbformat.read(path, as_version=4)
    client = NotebookClient(nb, timeout=600, kernel_name="python3",
                            resources={"metadata": {"path": here}})
    client.execute()
    nbformat.write(nb, path)
    print("executed", os.path.basename(path))
print("all notebooks executed with outputs")