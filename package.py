"""Build the same archive locally and on the CI runner."""
import hashlib
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZipInfo

def put(z, name, data):
    info = ZipInfo(name, (2026,1,1,0,0,0))
    info.external_attr = 0o100644 << 16
    z.writestr(info, data)

with ZipFile('relaylab.pyz', 'w') as z:
    for path in sorted(Path('src').glob('*.py')):
        put(z, path.name, path.read_bytes())

dist = Path('dist')
dist.mkdir(exist_ok=True)
archive = dist / 'RelayLab-v1.0.zip'
with ZipFile(archive,'w') as z:
    for name in ['relaylab.pyz','compose.yaml','lab.sh','README.md','PYTHON-LICENSE.txt','experiment.py']:
        put(z, name, Path(name).read_bytes())
    commit = subprocess.check_output(['git','rev-parse','HEAD'])
    put(z,'COMMIT.txt',commit)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
(dist / 'SHA256SUMS').write_text(f'{digest}  {archive.name}\n')
print(digest)
