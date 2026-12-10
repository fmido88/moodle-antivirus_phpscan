@antivirus @antivirus_phpscan
Feature: The PHP Scan antivirus settings can be managed
  In order to tune the PHP Scan antivirus
  As an administrator
  I need to see and change its settings

  Background:
    Given I log in as "admin"
    And I navigate to "Plugins > Antivirus plugins > PHP Scan" in site administration

  Scenario: The settings page shows the plugin settings
    Then I should see "Upload scanning"
    And I should see "Maximum file size (MB)"
    And I should see "Active signature files"
    And I should see "Scheduled scan"

  Scenario: Changing the maximum file size
    When I set the field "Maximum file size (MB)" to "20"
    And I press "Save changes"
    Then I should see "Changes saved"
    And the field "Maximum file size (MB)" matches value "20"
