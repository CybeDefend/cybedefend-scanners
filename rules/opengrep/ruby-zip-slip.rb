# Annotated test file for ruby-zip-slip. Deliberately vulnerable: do not run.
require "zip"
require "rubygems/package"
require "fileutils"

class ThemeImporter
  def unzip(file, dest)
    Zip::File.open(file) do |zip|
      zip.each do |entry|
        path = File.join(dest, entry.name)
        # ruleid: ruby-zip-slip
        FileUtils.mkdir_p(File.dirname(path))
        # ruleid: ruby-zip-slip
        entry.extract(path)
      end
    end
  end

  def unzip_write(file, dest)
    zip = Zip::File.open(file)
    zip.each do |entry|
      # ruleid: ruby-zip-slip
      File.open("#{dest}/#{entry.name}", "wb") { |f| f.write(entry.get_input_stream.read) }
    end
  end

  def untar(io, dest)
    Gem::Package::TarReader.new(io) do |tar|
      tar.each do |entry|
        target = File.join(dest, entry.full_name)
        if entry.directory?
          # ruleid: ruby-zip-slip
          FileUtils.mkdir_p(target)
        else
          # ruleid: ruby-zip-slip
          File.binwrite(target, entry.read)
        end
      end
    end
  end

  def checked(file, dest)
    root = File.expand_path(dest)
    Zip::File.open(file) do |zip|
      zip.each do |entry|
        path = File.expand_path(entry.name, root)
        raise "unsafe entry" unless path.start_with?(root + File::SEPARATOR)
        # ok: ruby-zip-slip
        entry.extract(path)
      end
    end
  end

  def flat(file, dest)
    Zip::File.open(file) do |zip|
      zip.each do |entry|
        # ok: ruby-zip-slip
        entry.extract(File.join(dest, File.basename(entry.name)))
      end
    end
  end

  def default_extract(file)
    Zip::File.open(file) do |zip|
      # rubyzip checks the entry's own name when no destination is given.
      # ok: ruby-zip-slip
      zip.each { |entry| entry.extract }
    end
  end

  def repo_name(repo, dest)
    # ok: ruby-zip-slip
    FileUtils.mkdir_p(File.join(dest, repo.full_name))
  end
end
