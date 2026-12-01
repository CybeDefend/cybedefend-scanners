# Annotated test file for ruby-regex-injection. Deliberately vulnerable: do not run.

class SearchController < ApplicationController
  def regexp_new
    # ruleid: ruby-regex-injection
    pattern = Regexp.new(params[:pattern])
    Post.all.select { |p| p.title =~ pattern }
  end

  def regexp_new_with_options
    # ruleid: ruby-regex-injection
    Regexp.new("^#{params[:prefix]}", Regexp::IGNORECASE)
  end

  def interpolated_literal
    # ruleid: ruby-regex-injection
    Post.all.select { |p| p.body =~ /#{params[:q]}/i }
  end

  def through_variable
    term = request.query_parameters["term"]
    # ruleid: ruby-regex-injection
    Regexp.compile(term + "$")
  end

  def escaped
    # ok: ruby-regex-injection
    Regexp.new(Regexp.escape(params[:q]), Regexp::IGNORECASE)
  end

  def escaped_literal
    # ok: ruby-regex-injection
    /\A#{Regexp.escape(params[:prefix])}/
  end

  def union_of_strings
    # ok: ruby-regex-injection
    Regexp.union(params[:words])
  end

  def case_when_literal_regex
    case params[:state]
    # ok: ruby-regex-injection
    when /top-/
      Article.top
    when "chronological"
      Article.latest
    end
  end

  def literal_regex_match
    # ok: ruby-regex-injection
    params[:q].to_s.gsub(/[^a-z]/, "")
  end

  def constant
    # ok: ruby-regex-injection
    Regexp.new("\\A[a-z0-9_]+\\z")
  end

  def plain_substring
    # ok: ruby-regex-injection
    Post.all.select { |p| p.title.include?(params[:q]) }
  end

  def matched_against_constant_regex
    # ok: ruby-regex-injection
    params[:email] =~ /\A[^@\s]+@[^@\s]+\z/
  end
end
