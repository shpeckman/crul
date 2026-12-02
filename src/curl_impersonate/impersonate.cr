module CurlImpersonate
  # Browser targets built into libcurl-impersonate, usable as `impersonate:` values.
  TARGETS = %w(
    edge99 edge101
    chrome99 chrome100 chrome101 chrome104 chrome107 chrome110 chrome116 chrome119 chrome120
    chrome123 chrome124 chrome131 chrome133a chrome136 chrome142 chrome145 chrome146 chrome150
    chrome151 chrome151_macos chrome152 chrome152_macos
    chrome99_android chrome131_android
    safari153 safari155 safari170 safari172_ios safari180 safari180_ios safari184 safari184_ios
    safari260 safari2601 safari260_ios safari270 safari270_ios
    firefox133 firefox135 firefox144 firefox147 firefox153 firefox154 firefox155
    tor145
  )

  # Short names that stand for the newest target of a browser, usable as `impersonate:` values.
  TARGET_ALIASES = {
    "chrome"          => "chrome152",
    "chrome_android"  => "chrome131_android",
    "edge"            => "edge101",
    "safari"          => "safari270",
    "safari_ios"      => "safari270_ios",
    "safari_beta"     => "safari270",
    "safari_ios_beta" => "safari270_ios",
    "firefox"         => "firefox155",
    "tor"             => "tor145",
  }

  # :nodoc:
  module Impersonate
    # Names of older curl_cffi releases.
    LEGACY_NAMES = {
      "safari15_3"     => "safari153",
      "safari15_5"     => "safari155",
      "safari17_0"     => "safari170",
      "safari17_2_ios" => "safari172_ios",
      "safari18_0"     => "safari180",
      "safari18_0_ios" => "safari180_ios",
      "safari18_4"     => "safari184",
      "safari18_4_ios" => "safari184_ios",
    }

    # Returns the libcurl-impersonate target name for *target*, resolving aliases.
    def self.resolve(target : String) : String
      TARGET_ALIASES[target]? || LEGACY_NAMES[target]? || target
    end
  end
end
