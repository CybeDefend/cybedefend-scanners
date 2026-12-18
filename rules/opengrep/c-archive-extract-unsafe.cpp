// Annotated test file for c-archive-extract-unsafe (C++ archive libraries). Deliberately vulnerable: do not run.
#include <JuceHeader.h>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <quazip/quazip.h>
#include <quazip/quazipfile.h>

bool qz_extract_all(const QString &archive, const QString &dest) {
    QuaZip zip(archive);
    zip.open(QuaZip::mdUnzip);
    for (bool more = zip.goToFirstFile(); more; more = zip.goToNextFile()) {
        QString name = zip.getCurrentFileName();
        QuaZipFile in(&zip);
        in.open(QIODevice::ReadOnly);
        QFile out(QDir(dest).filePath(name));
        // ruleid: c-archive-extract-unsafe
        out.open(QIODevice::WriteOnly);
        out.write(in.readAll());
    }
    return true;
}

bool qz_extract_info(QuaZip &zip, const QString &dest) {
    QuaZipFileInfo64 info;
    zip.getCurrentFileInfo(&info);
    QFile out(dest + "/" + info.name);
    // ruleid: c-archive-extract-unsafe
    return out.open(QIODevice::WriteOnly | QIODevice::Truncate);
}

bool qz_extract_set_name(QuaZip &zip, const QString &dest) {
    QString name = zip.getCurrentFileName();
    QFile out;
    out.setFileName(dest + "/" + name);
    // ruleid: c-archive-extract-unsafe
    return out.open(QIODevice::WriteOnly);
}

bool qz_read_only(QuaZip &zip, const QString &dest) {
    QString name = zip.getCurrentFileName();
    QFile probe(dest + "/" + name);
    // ok: c-archive-extract-unsafe
    return probe.open(QIODevice::ReadOnly);
}

bool qz_extract_checked(QuaZip &zip, const QString &dest) {
    QString name = zip.getCurrentFileName();
    if (name.contains("..") || QDir::isAbsolutePath(name))
        return false;
    QFile out(dest + "/" + name);
    // ok: c-archive-extract-unsafe
    return out.open(QIODevice::WriteOnly);
}

bool qz_extract_base_name(QuaZip &zip, const QString &dest) {
    QString name = QFileInfo(zip.getCurrentFileName()).fileName();
    QFile out(dest + "/" + name);
    // ok: c-archive-extract-unsafe
    return out.open(QIODevice::WriteOnly);
}

void juce_extract(juce::ZipFile &zip, const juce::File &dest) {
    for (int i = 0; i < zip.getNumEntries(); ++i) {
        const juce::ZipFile::ZipEntry *entry = zip.getEntry(i);
        juce::File target = dest.getChildFile(entry->filename);
        std::unique_ptr<juce::InputStream> in(zip.createStreamForEntry(i));
        FileOutputStream out(target);
        // ruleid: c-archive-extract-unsafe
        out.writeFromInputStream(*in, -1);
    }
}

void juce_extract_qualified(juce::ZipFile &zip, const juce::File &dest) {
    auto target = dest.getChildFile(zip.getEntry(0)->filename);
    std::unique_ptr<juce::InputStream> in(zip.createStreamForEntry(0));
    // A stream declared with a type qualified by its namespace does not take
    // the value of its constructor argument in the engine.
    juce::FileOutputStream out(target);
    // todoruleid: c-archive-extract-unsafe
    out.writeFromInputStream(*in, -1);
}

void juce_extract_inline(juce::ZipFile &zip, const juce::File &dest) {
    for (int i = 0; i < zip.getNumEntries(); ++i) {
        auto target = dest.getChildFile(zip.getEntry(i)->filename);
        // ruleid: c-archive-extract-unsafe
        target.create();
    }
}

void juce_extract_checked(juce::ZipFile &zip, const juce::File &dest) {
    for (int i = 0; i < zip.getNumEntries(); ++i) {
        auto target = dest.getChildFile(zip.getEntry(i)->filename);
        if (!target.isAChildOf(dest))
            continue;
        // ok: c-archive-extract-unsafe
        target.create();
    }
}

void juce_fixed_name(juce::ZipFile &zip, const juce::File &dest) {
    auto target = dest.getChildFile("settings.xml");
    // ok: c-archive-extract-unsafe
    target.replaceWithText(zip.getEntry(0)->filename);
}

bool qz_extract_subdir(QuaZip *zip, const QString &subdir, const QString &target) {
    QDir directory(target);
    do {
        QString name = zip->getCurrentFileName();
        // A filter on the prefix of the name does not keep it inside.
        if (!name.startsWith(subdir))
            continue;
        name.remove(0, subdir.size());
        QString absFilePath = directory.absoluteFilePath(name);
        // ruleid: c-archive-extract-unsafe
        if (!JlCompress::extractFile(zip, "", absFilePath))
            return false;
    } while (zip->goToNextFile());
    return true;
}

bool qz_extract_fixed(QuaZip *zip, const QString &target) {
    QDir directory(target);
    // ok: c-archive-extract-unsafe
    return JlCompress::extractFile(zip, "config.json", directory.absoluteFilePath("config.json"));
}

void juce_extract_pointer(juce::ZipFile *zip, const juce::File &dest) {
    auto target = dest.getChildFile(zip->getEntry(0)->filename);
    // ruleid: c-archive-extract-unsafe
    target.replaceWithText("");
}
