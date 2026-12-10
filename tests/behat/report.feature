@antivirus @antivirus_phpscan
Feature: Administrators can review the files flagged by the PHP Scan scheduled scan
  In order to follow up on suspicious files
  As an administrator
  I need to see the findings and dismiss them

  Background:
    Given the phpscan finding for "/var/www/phpscan-behat/shell.php" exists
    And I log in as "admin"

  Scenario: The report lists new findings
    When I visit "/lib/antivirus/phpscan/report.php"
    Then I should see "Findings"
    And I should see "/var/www/phpscan-behat/shell.php"
    And I should see "PHPSCAN_BEHAT_MARKER"

  Scenario: Dismissing a finding removes it from the new list
    Given I visit "/lib/antivirus/phpscan/report.php"
    When I click on "Dismiss" "button" in the "/var/www/phpscan-behat/shell.php" "table_row"
    Then I should not see "/var/www/phpscan-behat/shell.php"
    And I should see "No suspicious files have been found."
    And I follow "Dismissed"
    And I should see "/var/www/phpscan-behat/shell.php"

  Scenario: Dismissing all findings
    Given the phpscan finding for "/var/www/phpscan-behat/other.php" exists
    And I visit "/lib/antivirus/phpscan/report.php"
    And I should see "/var/www/phpscan-behat/other.php"
    When I press "Dismiss all"
    Then I should not see "/var/www/phpscan-behat/shell.php"
    And I should not see "/var/www/phpscan-behat/other.php"
    And I should see "No suspicious files have been found."
