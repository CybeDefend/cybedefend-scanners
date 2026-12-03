// Annotated test file for c-xml-external-entities. Deliberately vulnerable: do not run.
#include <libxml/parser.h>
#include <libxml/xmlreader.h>

xmlDocPtr parse_upload(const char *buf, int len) {
    // ruleid: c-xml-external-entities
    return xmlReadMemory(buf, len, "upload.xml", NULL, XML_PARSE_NOENT | XML_PARSE_NONET);
}

xmlDocPtr parse_file(const char *path) {
    int opts = XML_PARSE_NOBLANKS;
    // ruleid: c-xml-external-entities
    xmlDocPtr d = xmlReadFile(path, "UTF-8", XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR);
    // ok: c-xml-external-entities
    xmlDocPtr e = xmlReadFile(path, "UTF-8", opts);
    return d ? d : e;
}

xmlDocPtr parse_ctxt(const char *buf, int len) {
    xmlParserCtxtPtr ctxt = xmlNewParserCtxt();
    // ruleid: c-xml-external-entities
    xmlCtxtUseOptions(ctxt, XML_PARSE_NOENT);
    // ruleid: c-xml-external-entities
    ctxt->replaceEntities = 1;
    // ok: c-xml-external-entities
    ctxt->replaceEntities = 0;
    // ruleid: c-xml-external-entities
    return xmlCtxtReadMemory(ctxt, buf, len, NULL, NULL, XML_PARSE_NOENT);
}

void globals(void) {
    // ruleid: c-xml-external-entities
    xmlSubstituteEntitiesDefault(1);
    // ok: c-xml-external-entities
    xmlSubstituteEntitiesDefault(0);
    // ruleid: c-xml-external-entities
    xmlLoadExtDtdDefaultValue = XML_DETECT_IDS | XML_COMPLETE_ATTRS;
    // ok: c-xml-external-entities
    xmlLoadExtDtdDefaultValue = 0;
}

int reader(const char *path) {
    xmlTextReaderPtr r = xmlReaderForFile(path, NULL, XML_PARSE_NONET);
    // ruleid: c-xml-external-entities
    xmlTextReaderSetParserProp(r, XML_PARSER_SUBST_ENTITIES, 1);
    // ok: c-xml-external-entities
    xmlTextReaderSetParserProp(r, XML_PARSER_VALIDATE, 1);
    return 0;
}

xmlDocPtr later_flag(const char *buf, int len) {
    // ruleid: c-xml-external-entities
    return xmlReadMemory(buf, len, NULL, NULL, XML_PARSE_NONET | XML_PARSE_NOENT);
}

xmlDocPtr safe(const char *buf, int len) {
    // ok: c-xml-external-entities
    return xmlReadMemory(buf, len, "upload.xml", NULL, XML_PARSE_NONET | XML_PARSE_NOBLANKS);
}

void comment_only(void) {
    // A comment that mentions XML_PARSE_NOENT is not code.
    // ok: c-xml-external-entities
    const char *help = "do not use XML_PARSE_NOENT";
    (void)help;
}


/* --- adversarial cases --- */
xmlDocPtr load_settings(const char *buf, int len, int trusted) {
    // ok: c-xml-external-entities
    xmlDocPtr a = xmlReadMemory(buf, len, "settings.xml", NULL, XML_PARSE_NONET | XML_PARSE_NOBLANKS);
    // ruleid: c-xml-external-entities
    xmlDocPtr b = xmlReadMemory(buf, len, "settings.xml", NULL, XML_PARSE_NOENT | XML_PARSE_NONET);
    int opts = XML_PARSE_NOBLANKS;
    // ok: c-xml-external-entities
    xmlDocPtr c = xmlReadMemory(buf, len, "settings.xml", NULL, opts);
    // ok: c-xml-external-entities
    xmlSubstituteEntitiesDefault(0);
    return trusted ? b : (a ? a : c);
}

xmlDocPtr load_with_flag_variable(const char *buf, int len) {
    int opts = XML_PARSE_DTDLOAD | XML_PARSE_NOENT;
    /* the dangerous flags sit in a variable set two lines above */
    // todoruleid: c-xml-external-entities
    return xmlReadMemory(buf, len, "feed.xml", NULL, opts);
}
