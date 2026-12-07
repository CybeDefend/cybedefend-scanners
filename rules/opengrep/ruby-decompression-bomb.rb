# Annotated test file for ruby-decompression-bomb. Deliberately vulnerable: do not run.
require "zlib"
require "zip"
require "stringio"

MAX_BYTES = 10 * 1024 * 1024

class UploadsController < ApplicationController
  def gunzip
    # ruleid: ruby-decompression-bomb
    data = Zlib.gunzip(request.raw_post)
    render plain: data.bytesize.to_s
  end

  def inflate
    # ruleid: ruby-decompression-bomb
    data = Zlib::Inflate.inflate(Base64.decode64(params[:payload]))
    render plain: data
  end

  def reader
    gz = Zlib::GzipReader.new(params[:file].tempfile)
    # ruleid: ruby-decompression-bomb
    content = gz.read
    gz.close
    render plain: content
  end

  def reader_block
    Zlib::GzipReader.wrap(StringIO.new(request.body.read)) do |gz|
      # ruleid: ruby-decompression-bomb
      @lines = gz.readlines
    end
  end

  def reader_inline
    # ruleid: ruby-decompression-bomb
    body = Zlib::GzipReader.new(StringIO.new(request.raw_post)).read
    render plain: body
  end

  def inflater
    zi = Zlib::Inflate.new(Zlib::MAX_WBITS + 32)
    # ruleid: ruby-decompression-bomb
    out = zi.inflate(request.raw_post)
    zi.close
    render plain: out
  end

  def zip_entry
    Zip::File.open(params[:file].path) do |zip|
      zip.each do |entry|
        # ruleid: ruby-decompression-bomb
        @content = entry.get_input_stream.read
      end
    end
  end

  def zip_read
    Zip::File.open(params[:file].path) do |zip|
      # ruleid: ruby-decompression-bomb
      @manifest = zip.read("manifest.json")
    end
  end

  def zip_stream_block
    Zip::File.open(params[:file].path) do |zip|
      zip.each do |entry|
        entry.get_input_stream do |io|
          # ruleid: ruby-decompression-bomb
          IO.copy_stream(io, Rails.root.join("tmp", File.basename(entry.name)))
        end
      end
    end
  end

  def reader_chunked
    gz = Zlib::GzipReader.new(params[:file].tempfile)
    total = 0
    out = +""
    # ok: ruby-decompression-bomb
    while (chunk = gz.read(16_384))
      total += chunk.bytesize
      raise "too large" if total > MAX_BYTES
      out << chunk
    end
    render plain: out
  end

  def inflater_streaming
    zi = Zlib::Inflate.new
    total = 0
    # ok: ruby-decompression-bomb
    zi.inflate(request.raw_post) do |chunk|
      total += chunk.bytesize
      raise "too large" if total > MAX_BYTES
    end
  end

  def zip_checked
    Zip::File.open(params[:file].path) do |zip|
      zip.each do |entry|
        raise "entry too large" if entry.size > MAX_BYTES
        # ok: ruby-decompression-bomb
        @content = entry.get_input_stream.read
      end
    end
  end

  def compress_only
    # ok: ruby-decompression-bomb
    Zlib.gzip(request.raw_post)
  end

  def plain_read
    # ok: ruby-decompression-bomb
    File.open(params[:path]).read
  end

  def unrelated_read(reader)
    # A reader object of the application, not a decompressor.
    # ok: ruby-decompression-bomb
    reader.read
  end
end
