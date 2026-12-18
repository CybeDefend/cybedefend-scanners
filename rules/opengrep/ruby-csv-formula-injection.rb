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

# Flows across methods and classes (cross-file taint analysis, Opengrep 2.1).
class CsvFormulaInjectionFlowController < ApplicationController
  before_action :load_value, only: [:value_set_by_filter]
  before_action :load_record, only: [:record_set_by_filter]

  def value_set_by_filter
    # ruleid: ruby-csv-formula-injection
    CSV.generate_line([@loaded, "note"])
  end

  def record_set_by_filter
    # ok: ruby-csv-formula-injection
    CSV.generate_line([@record.name, "note"])
  end

  def sink_in_private_method
    run_with(params[:value])
  end

  def value_returned_by_method
    v = requested_value
    # ruleid: ruby-csv-formula-injection
    CSV.generate_line([v, "note"])
  end

  def value_through_method
    v = same_value(params[:value])
    # ruleid: ruby-csv-formula-injection
    CSV.generate_line([v, "note"])
  end

  def constant_returned_by_method
    v = fixed_value(params[:value])
    # ok: ruby-csv-formula-injection
    CSV.generate_line([v, "note"])
  end

  def number_returned_by_method
    v = numeric_value(params[:value])
    # ok: ruby-csv-formula-injection
    CSV.generate_line([v, "note"])
  end

  def sink_in_service_object
    CsvFormulaInjectionFlowService.new(params[:value]).call
  end

  def sink_in_class_method
    CsvFormulaInjectionFlowService.run(params[:value])
  end

  def number_given_to_class_method
    CsvFormulaInjectionFlowService.run_checked(params[:value].to_i)
  end

  private

  def load_value
    @loaded = params[:value]
  end

  def load_record
    @record = Record.find(params[:id])
  end

  def run_with(v)
    # ruleid: ruby-csv-formula-injection
    CSV.generate_line([v, "note"])
  end

  def requested_value
    params[:value]
  end

  def same_value(value)
    value
  end

  def fixed_value(_value)
    "fixed"
  end

  def numeric_value(value)
    value.to_i
  end
end

class CsvFormulaInjectionFlowService
  def self.run(v)
    # ruleid: ruby-csv-formula-injection
    CSV.generate_line([v, "note"])
  end

  def self.run_checked(v)
    # ok: ruby-csv-formula-injection
    CSV.generate_line([v, "note"])
  end

  def initialize(value)
    @value = value
  end

  def call
    # ruleid: ruby-csv-formula-injection
    CSV.generate_line([@value, "note"])
  end
end

# Records selected by a request value, written by a helper.
class CsvRecordsFlowController < ApplicationController
  include CsvRecordsFlowHelper

  def index
    scope = Role.sorted
    scope = scope.where(id: params[:ids]) if params[:ids].present?
    @roles = scope.to_a
    send_data(roles_to_csv(@roles), type: 'text/csv')
  end

  def echo
    send_data(echo_to_csv(params[:label]), type: 'text/csv')
  end
end

module CsvRecordsFlowHelper
  def roles_to_csv(roles)
    CSV.generate do |csv|
      # ok: ruby-csv-formula-injection
      csv << roles.collect(&:position)
    end
  end

  def echo_to_csv(label)
    CSV.generate do |csv|
      # ruleid: ruby-csv-formula-injection
      csv << [label]
    end
  end
end
