<?php
// Annotated test file for php-xxe-entity-substitution. Deliberately vulnerable: do not run.

function import(string $xml)
{
    $dom = new DOMDocument();
    // ruleid: php-xxe-entity-substitution
    $dom->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);
    // ruleid: php-xxe-entity-substitution
    $sx = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
    // ruleid: php-xxe-entity-substitution
    $el = new SimpleXMLElement($xml, LIBXML_DTDLOAD);
    // ruleid: php-xxe-entity-substitution
    libxml_disable_entity_loader(false);
    $reader = new XMLReader();
    $reader->XML($xml);
    // ruleid: php-xxe-entity-substitution
    $reader->setParserProperty(XMLReader::SUBST_ENTITIES, true);
    // ruleid: php-xxe-entity-substitution
    $dom->substituteEntities = true;
    return [$sx, $el];
}

function safe(string $xml)
{
    $dom = new DOMDocument();
    // ok: php-xxe-entity-substitution
    $dom->loadXML($xml);
    // ok: php-xxe-entity-substitution
    $dom->loadXML($xml, LIBXML_NONET | LIBXML_NOCDATA);
    // ok: php-xxe-entity-substitution
    $sx = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOCDATA);
    // ok: php-xxe-entity-substitution
    libxml_disable_entity_loader(true);
    // ok: php-xxe-entity-substitution
    $dom->substituteEntities = false;
    // ok: php-xxe-entity-substitution
    $fixed = simplexml_load_string('<config><debug>0</debug></config>', 'SimpleXMLElement', LIBXML_NOENT);
    return [$sx, $fixed];
}

// ---- Adversarial cases ----
function adv5_xxe1($xml) {
  // ruleid: php-xxe-entity-substitution
  $d = new DOMDocument(); $d->loadXML($xml, LIBXML_NOENT); }
function adv5_xxe2($xml) {
  // ruleid: php-xxe-entity-substitution
  libxml_disable_entity_loader(false); }
function adv5_xxe3($xml) {
  // ok: php-xxe-entity-substitution
  $d = new DOMDocument(); $d->loadXML($xml, LIBXML_NONET); }
function adv5_xxe4($xml) {
  // ruleid: php-xxe-entity-substitution
  $x = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT | LIBXML_DTDLOAD); }
function adv5_xxe5($xml) {
  // ruleid: php-xxe-entity-substitution
  $r = new XMLReader(); $r->xml($xml); $r->setParserProperty(XMLReader::SUBST_ENTITIES, true); }
