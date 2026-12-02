// Annotated test file for csharp-insecure-deserialization. Deliberately vulnerable: do not run.
using System.IO;
using System.Runtime.Remoting.Channels;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text.Json;
using System.Web.Script.Serialization;
using System.Web.UI;

namespace Samples
{
    public class Loader
    {
        public object Load(Stream input)
        {
            var formatter = new BinaryFormatter();
            // ruleid: csharp-insecure-deserialization
            return formatter.Deserialize(input);
        }

        public object Inline(Stream input)
        {
            // ruleid: csharp-insecure-deserialization
            return new BinaryFormatter().Deserialize(input);
        }

        public object ViewState(string data)
        {
            LosFormatter los = new LosFormatter();
            // ruleid: csharp-insecure-deserialization
            return los.Deserialize(data);
        }

        public object Ndc(Stream s)
        {
            var ser = new NetDataContractSerializer();
            // ruleid: csharp-insecure-deserialization
            return ser.ReadObject(s);
        }

        public object Js(string json)
        {
            // ruleid: csharp-insecure-deserialization
            var serializer = new JavaScriptSerializer(new SimpleTypeResolver());
            return serializer.DeserializeObject(json);
        }

        public void Remoting(BinaryServerFormatterSinkProvider provider)
        {
            // ruleid: csharp-insecure-deserialization
            provider.TypeFilterLevel = TypeFilterLevel.Full;
        }

        public void Save(Stream output, object graph)
        {
            // Serializing does not create objects from untrusted data.
            // ok: csharp-insecure-deserialization
            new BinaryFormatter().Serialize(output, graph);
        }

        public Order SafeJson(string json)
        {
            // ok: csharp-insecure-deserialization
            return JsonSerializer.Deserialize<Order>(json);
        }

        public object PlainJs(string json)
        {
            // Without a type resolver JavaScriptSerializer creates only the requested type.
            // ok: csharp-insecure-deserialization
            return new JavaScriptSerializer().Deserialize<Order>(json);
        }

        public object Contract(Stream s)
        {
            // ok: csharp-insecure-deserialization
            return new DataContractSerializer(typeof(Order)).ReadObject(s);
        }
    }

    public class PicklerSamples
    {
        public object Load(Stream body)
        {
            var serializer = FsPickler.CreateBinarySerializer();
            // ruleid: csharp-insecure-deserialization
            return serializer.Deserialize<object>(body);
        }

        public Order LoadJson(TextReader reader)
        {
            // ruleid: csharp-insecure-deserialization
            return CsPickler.CreateJsonSerializer(indent: false).UnPickleOfString<Order>(reader.ReadToEnd());
        }

        public byte[] Save(Order order)
        {
            var serializer = FsPickler.CreateBinarySerializer();
            // Writing is not the dangerous direction.
            // ok: csharp-insecure-deserialization
            return serializer.Pickle(order);
        }
    }
}
