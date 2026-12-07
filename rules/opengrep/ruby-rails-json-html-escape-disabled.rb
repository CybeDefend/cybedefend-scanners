# Annotated test file for ruby-rails-json-html-escape-disabled. Deliberately vulnerable: do not run.

# ruleid: ruby-rails-json-html-escape-disabled
ActiveSupport.escape_html_entities_in_json = false

Rails.application.configure do
  # ruleid: ruby-rails-json-html-escape-disabled
  config.active_support.escape_html_entities_in_json = false
end

# ok: ruby-rails-json-html-escape-disabled
ActiveSupport.escape_html_entities_in_json = true

Rails.application.configure do
  # ok: ruby-rails-json-html-escape-disabled
  config.active_support.escape_html_entities_in_json = true
end
