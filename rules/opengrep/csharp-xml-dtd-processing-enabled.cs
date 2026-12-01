// Annotated test file for csharp-xml-dtd-processing-enabled. Deliberately vulnerable: do not run.
using System.IO;
using System.Xml;

namespace Samples
{
    public class XmlLoader
    {
        public XmlReader Reader(Stream input)
        {
            // ruleid: csharp-xml-dtd-processing-enabled
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
            return XmlReader.Create(input, settings);
        }

        public XmlReader Assigned(Stream input)
        {
            var settings = new XmlReaderSettings();
            // ruleid: csharp-xml-dtd-processing-enabled
            settings.DtdProcessing = DtdProcessing.Parse;
            return XmlReader.Create(input, settings);
        }

        public XmlTextReader Legacy(Stream input)
        {
            var reader = new XmlTextReader(input);
            // ruleid: csharp-xml-dtd-processing-enabled
            reader.ProhibitDtd = false;
            return reader;
        }

        public XmlReader Prohibit(Stream input)
        {
            // ok: csharp-xml-dtd-processing-enabled
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
            return XmlReader.Create(input, settings);
        }

        public XmlReader Ignore(Stream input)
        {
            // ok: csharp-xml-dtd-processing-enabled
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore };
            return XmlReader.Create(input, settings);
        }
    }
}
