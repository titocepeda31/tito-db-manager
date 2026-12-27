<?php
declare(strict_types=1);
namespace TitoLabs\DbManager;

use PhpMyAdmin\SqlParser\Lexer;
use PhpMyAdmin\SqlParser\Parser;
use PhpMyAdmin\SqlParser\Token;

/** Parsing is for statement boundaries and supported syntax, never a SQL sandbox. */
final class SqlPlan
{
    public function parse(string $sql): array
    {
        if ($sql === '' || strlen($sql) > 262144 || str_contains($sql, "\0") || !mb_check_encoding($sql, 'UTF-8')) {
            throw new Problem('sql_utf8_max_256k_required');
        }
        if (preg_match('~/\*\s*(?:!|M!)|^\s*DELIMITER\b~im', $sql)) {
            throw new Problem('dynamic_or_executable_sql_not_supported');
        }
        $lexer = new Lexer($sql, false, ';');
        if ($lexer->errors) {
            throw new Problem('sql_parse_error');
        }
        $parts = [];
        $buffer = '';
        foreach ($lexer->list->tokens as $token) {
            if ($token->type === Token::TYPE_DELIMITER) {
                if (trim($buffer) !== '') {
                    $parts[] = trim($buffer);
                }
                $buffer = '';
            } elseif ($token->type === Token::TYPE_COMMENT) {
                $buffer .= ' ';
            } else {
                if (!in_array($token->type, [Token::TYPE_STRING, Token::TYPE_NUMBER, Token::TYPE_WHITESPACE], true)) {
                    $word = strtoupper((string) $token->value);
                    if (in_array($word, ['OUTFILE','DUMPFILE','INFILE','LOAD_FILE','SLEEP','BENCHMARK',
                        'GET_LOCK','RELEASE_LOCK','PREPARE','EXECUTE','CALL','DEFINER','TRIGGER',
                        'PROCEDURE','FUNCTION','EVENT','TABLESPACE','DIRECTORY','PLUGIN','COMPONENT',
                        'SERVER','DATABASE','SCHEMA','USER','GRANT','REVOKE','FLUSH','SHUTDOWN','KILL'], true)
                        || str_starts_with((string) $token->token, '@')) {
                        throw new Problem('statement_capability_not_supported');
                    }
                }
                $buffer .= $token->token;
            }
        }
        if (!$parts || count($parts) > 100) {
            throw new Problem('one_to_100_statements_required');
        }
        foreach ($parts as $statement) {
            if (!preg_match('/^(?:CREATE\s+(?:(?:UNIQUE|FULLTEXT|SPATIAL)\s+)?(?:TABLE|INDEX)|ALTER\s+TABLE|DROP\s+(?:TABLE|INDEX)|INSERT\b|UPDATE\b|DELETE\b)/i', $statement)) {
                throw new Problem('statement_type_not_supported');
            }
            $parser = new Parser($statement);
            if ($parser->errors || count($parser->statements) !== 1) {
                throw new Problem('sql_parse_error');
            }
        }
        return $parts;
    }

    public function summary(string $sql): array
    {
        return array_map(static function (string $statement): array {
            preg_match('/^([A-Z]+)/i', $statement, $match);
            $type = strtoupper($match[1]);
            return ['type' => $type, 'changes_data' => in_array($type, ['INSERT','UPDATE','DELETE'], true),
                'implicit_commit_possible' => in_array($type, ['CREATE','ALTER','DROP'], true)];
        }, $this->parse($sql));
    }
}
