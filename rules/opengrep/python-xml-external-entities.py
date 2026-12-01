# Annotated test file for python-xml-external-entities. Deliberately vulnerable: do not run.
import xml.sax
from xml.sax.handler import feature_external_ges

import defusedxml.ElementTree
from lxml import etree

# ruleid: python-xml-external-entities
parser = etree.XMLParser(resolve_entities=True)

# ruleid: python-xml-external-entities
net_parser = etree.XMLParser(no_network=False, load_dtd=True)

# ruleid: python-xml-external-entities
big_parser = etree.XMLParser(huge_tree=True)

sax_parser = xml.sax.make_parser()
# ruleid: python-xml-external-entities
sax_parser.setFeature(feature_external_ges, True)

# ruleid: python-xml-external-entities
sax_parser.setFeature("http://xml.org/sax/features/external-parameter-entities", True)

# ok: python-xml-external-entities
safe_parser = etree.XMLParser(resolve_entities=False, no_network=True)

# ok: python-xml-external-entities
default_parser = etree.XMLParser(remove_blank_text=True)

# ok: python-xml-external-entities
sax_parser.setFeature(feature_external_ges, False)


def parse(data):
    # ok: python-xml-external-entities
    return defusedxml.ElementTree.fromstring(data)
