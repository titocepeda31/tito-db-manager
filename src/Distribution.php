<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

final class Distribution
{
    public static function verify(string $root):array
    {
        $root=realpath($root);$file=$root.'/manifest.json';
        if(!$root||!is_file($file)||is_link($file)||filesize($file)>2097152)throw new Problem('distribution_manifest_required');
        try{$manifest=json_decode(file_get_contents($file),true,8,JSON_THROW_ON_ERROR);}catch(\JsonException){throw new Problem('distribution_manifest_invalid');}
        if(!is_array($manifest)||!preg_match('/^[a-f0-9]{40}$/D',$manifest['source_commit']??'')||!is_array($manifest['files']??null))throw new Problem('distribution_manifest_invalid');
        foreach($manifest['files'] as $path=>$expected){
            if(!is_string($path)||$path===''||str_starts_with($path,'/')||str_contains($path,'\\')||str_contains($path,"\0")||in_array('..',explode('/',$path),true))throw new Problem('distribution_path_invalid');
            $cursor=$root;foreach(explode('/',$path) as $part){$cursor.='/'.$part;if(is_link($cursor))throw new Problem('distribution_path_invalid');}
            if(!is_file($cursor)||!preg_match('/^[a-f0-9]{64}$/D',(string)$expected)||!hash_equals($expected,hash_file('sha256',$cursor)))throw new Problem('distribution_checksum_failed');
        }
        if(!isset($manifest['files']['vendor/autoload.php'],$manifest['files']['composer.lock']))throw new Problem('distribution_dependencies_required');
        return ['source_commit'=>$manifest['source_commit'],'verified_files'=>count($manifest['files'])];
    }
}
