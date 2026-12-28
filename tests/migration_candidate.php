<?php
declare(strict_types=1);
require dirname(__DIR__).'/vendor/autoload.php';
use TitoLabs\DbManager\SqlPlan;
$review=json_decode(file_get_contents(__DIR__.'/fixtures/113-review.json'),true,8,JSON_THROW_ON_ERROR);
$sql=file_get_contents(__DIR__.'/fixtures/113_password_reset_tokens.sql');
if(!hash_equals($review['sha256'],hash('sha256',$sql)))throw new RuntimeException('Candidate content hash changed');
$plan=(new SqlPlan())->parse($sql);
if(count($plan)!==1)throw new RuntimeException('Unexpected candidate statement count');
echo "PASS SQL113: pinned content hash and parser compatibility; no database execution.\n";
