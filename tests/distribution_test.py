import importlib.util
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
import zipfile

root=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('builder',root/'scripts/build_distribution.py');builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
php=os.environ.get('TASK_PHP',shutil.which('php') or 'php')
if '/' in php:php=str(pathlib.Path(php).resolve())
private=root/'config.php';assert not private.exists(),'Never overwrite a private configuration'
marker=b'SYNTHETIC-DISTRIBUTION-EXCLUSION-MARKER'
try:
    private.write_bytes(marker)
    with tempfile.TemporaryDirectory(prefix='dbm-dist-') as directory:
        directory=pathlib.Path(directory)
        a=builder.build(root,directory/'first');b=builder.build(root,directory/'second')
        assert a.read_bytes()==b.read_bytes(),'ZIP must be reproducible for the same source/vendor'
        with zipfile.ZipFile(a) as archive:
            assert not any('/config.php' in n or '/.env' in n or '/../' in n or '/runtime/' in n for n in archive.namelist())
            assert not any(marker in archive.read(n) for n in archive.namelist())
            archive.extractall(directory/'extracted')
        package=directory/'extracted/tito-db-manager'
        assert (package/'THIRD_PARTY_NOTICES.json').is_file()
        result=subprocess.run([php,str(package/'bin/hosting.php'),'check'],capture_output=True,text=True)
        assert result.returncode==0,result.stdout+result.stderr
        report=json.loads(result.stdout);assert report['state']=='requirements_ready'
        assert report['distribution']['source_commit']==subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
        with socket.socket() as listener:listener.bind(('127.0.0.1',0));port=listener.getsockname()[1]
        server=subprocess.Popen([php,'-S','127.0.0.1:'+str(port),'-t',str(package)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            denied=False
            for _ in range(30):
                try:urllib.request.urlopen('http://127.0.0.1:'+str(port)+'/bin/hosting.php',timeout=1);raise AssertionError('Setup exposed by HTTP')
                except urllib.error.HTTPError as error:assert error.code==404;denied=True;break
                except urllib.error.URLError:time.sleep(.1)
            assert denied
        finally:server.terminate();server.wait(timeout=5)
        with (package/'src/ApprovalPolicy.php').open('a') as target:target.write('\n// synthetic tamper\n')
        bad=subprocess.run([php,str(package/'bin/hosting.php'),'check'],capture_output=True,text=True)
        assert bad.returncode!=0 and 'distribution_checksum_failed' in bad.stderr
    print('PASS ZIP: deterministic bytes, locked vendor/licenses, config exclusion, extracted CLI, HTTP denied, tamper rejected')
finally:private.unlink()
