#!/usr/bin/env python3
"""Build an immutable runtime ZIP. No deployment, database access or secrets."""
import argparse
import hashlib
import json
import pathlib
import stat
import subprocess
import zipfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(root, destination):
    source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    subprocess.run(['git','diff','--exit-code','HEAD','--'],cwd=root,check=True,stdout=subprocess.DEVNULL)
    if subprocess.check_output(['git','ls-files','--others','--exclude-standard'],cwd=root,text=True).strip():
        raise ValueError('Commit source files before packaging')
    payload={}
    for folder in ['src','bin','web','examples','docs','vendor']:
        for path in sorted((root/folder).rglob('*')):
            if path.is_symlink():raise ValueError('Distribution symlink rejected')
            if not path.is_file():continue
            relative=path.relative_to(root)
            if any(part in ['.git','.github','tests','test','__pycache__'] for part in relative.parts):continue
            if path.name=='config.php' or path.name=='.env' or path.name.startswith('.env.'):
                raise ValueError('Private configuration cannot be packaged')
            payload[relative.as_posix()]=path.read_bytes()
    for name in ['composer.json','composer.lock','README.md','.htaccess']:
        path=root/name
        if path.is_symlink():raise ValueError('Distribution symlink rejected')
        payload[name]=path.read_bytes()
    if 'vendor/autoload.php' not in payload:raise ValueError('Install locked Composer dependencies')
    lock=json.loads(payload['composer.lock'])
    notices=[{'name':p['name'],'version':p['version'],'licenses':p.get('license',[]),'source':p.get('source',{}).get('url')} for p in lock['packages']]
    payload['THIRD_PARTY_NOTICES.json']=(json.dumps(notices,sort_keys=True,indent=2)+'\n').encode()
    manifest={'format':1,'source_commit':source,'composer_lock_sha256':digest(payload['composer.lock']),
              'files':{name:digest(data) for name,data in sorted(payload.items())}}
    payload['manifest.json']=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    destination.mkdir(parents=True,exist_ok=True)
    archive=destination/('tito-db-manager-'+source[:12]+'.zip')
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as output:
        for name,data in sorted(payload.items()):
            info=zipfile.ZipInfo('tito-db-manager/'+name,(1980,1,1,0,0,0));info.create_system=3
            info.external_attr=(stat.S_IFREG|0o600)<<16;info.compress_type=zipfile.ZIP_DEFLATED
            output.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    checksum=digest(archive.read_bytes())
    (destination/(archive.name+'.sha256')).write_text(checksum+'  '+archive.name+'\n')
    (destination/'BUILD-INFO.json').write_text(json.dumps({'source_commit':source,'archive':archive.name,'sha256':checksum,
        'composer_lock_sha256':manifest['composer_lock_sha256'],'files':len(payload)},indent=2)+'\n')
    return archive


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);args=parser.parse_args()
    print(build(pathlib.Path(__file__).resolve().parents[1],pathlib.Path(args.output).resolve()).name)
