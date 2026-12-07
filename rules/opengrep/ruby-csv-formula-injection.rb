# Annotated test file for ruby-csv-formula-injection. Deliberately vulnerable: do not run.
require "csv"

class ExportsController < ApplicationController
  def escape_csv_cell(value)
    value.to_s.start_with?("=", "+", "-", "@") ? "'#{value}" : value
  end

  def index
    name = params[:name]
    data = CSV.generate do |csv|
      # ruleid: ruby-csv-formula-injection
      csv << ["Name", name]
      # ruleid: ruby-csv-formula-injection
      csv << ["Title", "Report for #{name}"]
      # ok: ruby-csv-formula-injection
      csv << ["Name", escape_csv_cell(name)]
      # ok: ruby-csv-formula-injection
      csv << ["Count", params[:count].to_i]
      # ok: ruby-csv-formula-injection
      csv << ["Name", "Email"]
      # ok: ruby-csv-formula-injection
      csv << ["Name", "'#{name}"]
      # Stored rows are not request text (known limit of this rule).
      Order.where(customer_id: params[:customer_id]).find_each do |order|
        # ok: ruby-csv-formula-injection
        csv << [order.reference, order.note]
      end
    end
    send_data data, filename: "export.csv"
  end

  def line
    # ruleid: ruby-csv-formula-injection
    line = CSV.generate_line([params[:title], params[:note]])
    # ruleid: ruby-csv-formula-injection
    other = [params[:comment]].to_csv
    status = params[:status]
    if %w[open closed].include?(status)
      # ok: ruby-csv-formula-injection
      ok = CSV.generate_line([status])
    end
    items = []
    # ok: ruby-csv-formula-injection
    items << params[:title]
    render plain: line + other + ok.to_s
  end

  def xlsx
    package = Axlsx::Package.new
    package.workbook.add_worksheet(name: "Export") do |sheet|
      # ruleid: ruby-csv-formula-injection
      sheet.add_row [params[:label], 1]
      # ok: ruby-csv-formula-injection
      sheet.add_row [params[:label]], escape_formulas: true
    end
    send_data package.to_stream.read
  end
end
