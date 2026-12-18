<?php
// Annotated test file for php-csv-formula-injection. Deliberately vulnerable: do not run.

use League\Csv\EscapeFormula;
use League\Csv\Writer;
use PhpOffice\PhpSpreadsheet\Cell\DataType;
use PhpOffice\PhpSpreadsheet\Spreadsheet;

function escape_csv_cell($v)
{
    return preg_match('/^[=+\-@\t\r]/', $v) ? "'" . $v : $v;
}

function plain_export()
{
    $name = $_GET['name'];
    $out = fopen('php://output', 'w');
    // ruleid: php-csv-formula-injection
    fputcsv($out, ['Name', $name]);
    // ruleid: php-csv-formula-injection
    fputcsv($out, ["Report for $name"]);
    // ok: php-csv-formula-injection
    fputcsv($out, ['Name', escape_csv_cell($name)]);
    // ok: php-csv-formula-injection
    fputcsv($out, ['Count', (int) $_GET['count']]);
    // ok: php-csv-formula-injection
    fputcsv($out, ['Name', 'Email']);
    // ok: php-csv-formula-injection
    fputcsv($out, ['Name', "'" . $name]);
    $status = $_GET['status'];
    if (in_array($status, ['open', 'closed'], true)) {
        // ok: php-csv-formula-injection
        fputcsv($out, [$status]);
    }
}

function league()
{
    $writer = Writer::createFromString();
    // ruleid: php-csv-formula-injection
    $writer->insertOne([$_POST['title'], $_POST['note']]);
    // ruleid: php-csv-formula-injection
    $writer->insertAll([[$_POST['comment']]]);
    $safeWriter = Writer::createFromString();
    $safeWriter->addFormatter(new EscapeFormula());
    // ok: php-csv-formula-injection
    $safeWriter->insertOne([$_POST['title']]);
    // ok: php-csv-formula-injection
    $collection->insertOne(['title' => $_POST['title']]);
}

function spreadsheet()
{
    $label = $_POST['label'];
    $spreadsheet = new Spreadsheet();
    $sheet = $spreadsheet->getActiveSheet();
    // ruleid: php-csv-formula-injection
    $sheet->setCellValue('A1', $label);
    // ruleid: php-csv-formula-injection
    $sheet->fromArray([[$label, 1]], null, 'A2');
    // ok: php-csv-formula-injection
    $sheet->setCellValueExplicit('A3', $label, DataType::TYPE_STRING);
    // ok: php-csv-formula-injection
    $sheet->setCellValue('A4', strlen($label));
    // ok: php-csv-formula-injection
    $sheet->setCellValue('A5', 'Label');
}

// ---- Adversarial cases ----
function adv5_csv1($h) {
  // ruleid: php-csv-formula-injection
  fputcsv($h, [$_POST['name'], $_POST['comment']]); }
function adv5_csv2($h) {
  // ok: php-csv-formula-injection
  fputcsv($h, [(int) $_POST['qty']]); }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait CsvFormulaInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }
}

class CsvFormulaInjectionFlowController
{
    use CsvFormulaInjectionFlowTrait;

    private CsvFormulaInjectionFlowService $service;

    public function sinkInTrait()
    {
        $this->runFromTrait($_GET['value']);
    }

    public function sinkInPrivateMethod()
    {
        $this->runWith($_GET['value']);
    }

    public function valueReturnedByMethod()
    {
        $v = $this->requestedValue();
        // ruleid: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        CsvFormulaInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }

    private function requestedValue()
    {
        return $_GET['value'];
    }

    private function sameValue($value)
    {
        return $value;
    }

    private function fixedValue($value)
    {
        return 'fixed';
    }

    private function numericValue($value)
    {
        return (int) $value;
    }
}

class CsvFormulaInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }

    public static function runStatic($v)
    {
        // ruleid: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }

    public function runChecked($v)
    {
        // ok: php-csv-formula-injection
        fputcsv($out, ['Name', $v]);
    }
}

function csv_formula_injection_flow_function($v)
{
    // ruleid: php-csv-formula-injection
    fputcsv($out, ['Name', $v]);
}

csv_formula_injection_flow_function($_POST['value']);
