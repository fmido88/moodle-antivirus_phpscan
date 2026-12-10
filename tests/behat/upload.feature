@antivirus @antivirus_phpscan @_file_upload @javascript
Feature: Files are scanned by the PHP Scan antivirus when they are uploaded
  In order to keep infected files out of the site
  As a user
  I need clean files to be accepted and infected files to be rejected

  Background:
    Given the phpscan test signature is installed
    And I log in as "admin"
    And I follow "Private files" in the user menu

  Scenario: A clean file can be uploaded
    When I upload "lib/antivirus/phpscan/tests/fixtures/clean.txt" file to "Files" filemanager
    And I press "Save changes"
    Then I should see "1" elements in "Files" filemanager
    And I should see "clean.txt" in the ".fp-content .fp-file" "css_element"

  Scenario: An infected file is rejected
    When I upload "lib/antivirus/phpscan/tests/fixtures/phpscan_fixture.txt" to "Files" filemanager and it is rejected as infected
    Then I should not see "phpscan_fixture.txt"
