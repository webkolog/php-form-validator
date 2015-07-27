# W-PHP Form Validator

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PHP Version Required](https://img.shields.io/badge/php-%3D%205.4-8892bf.svg)](https://php.net)

**Version:** 1.0.0

**Created Date:** 2015-07-27

**Last Updated:** 2015-07-27

**Created By:** Ali Mantar (Ali Candan) ([@webkolog](https://github.com/webkolog))

**Website:** [http://webkolog.net](http://webkolog.net)

**Copyright:** (c) 2015 Ali Mantar (Ali Candan)

**License:** MIT License ([http://mit-license.org](http://mit-license.org))

---

**W-PHP Form Validator** is a lightweight, flexible, and multilingual PHP form validation utility designed to streamline server-side data checking. It allows you to enforce strict validation rules on raw values or directly against global `$_POST`/`$_GET` superglobals, providing customizable localized feedback errors.

## Features

* 🌍 **Multilingual Localization:** Easily switch error reporting languages (`en`, `tr`, etc.) using external dictionary files.
* 🗄️ **Database Integration (PDO):** Built-in rules like `is_unique`, `valid_id`, and `valid_data` interface directly with your database connection to prevent duplicate entries or verify record existence.
* 🧼 **Turkish Character Support:** Full multi-language character (`ğüşıöç`) compliance inside core string filters.
* 🛠️ **Robust Validation Rules:** 
  * Structural checks: `required`, `matches`, `min_len`, `max_len`, `range_len`
  * Numeric range filters: `greater_than`, `less_than`, `range`
  * Chronological checks: `date_range`, `date_less`, `date_greater`, `age_range`, `age_greater`, `age_less`
  * Pattern compliance: `alpha`, `hex`, `num`, `int`, `dec`, `valid_email`, `valid_emails`, `valid_ip`, `valid_port`, `valid_url`, `valid_hexcolor`, and raw custom `regex[]`.
* 🪄 **Helper Callbacks:** Ability to inject custom pre-processing or sanitization helper functions during standard request parsing.

---

## Installation & Setup

1. Clone or download the repository into your project directory:
```bash
   git clone https://github.com/webkolog/php-form-validator.git
```

2. Create a `languages/` subfolder adjacent to the `FormValidator.php` file.
3. Add a language configuration file (e.g., `languages/en.php`) returning an array of error string templates:

```php
<?php
// languages/en.php
return [
    'required' => 'The :label field is required.',
    'valid_email' => 'The :label field must contain a valid email address.',
    'min_len' => 'The :label field must be at least :min_len characters long.',
    'is_unique' => 'This :label is already taken.'
];

```

---

## Usage Overview

### 1. Basic Initialization

Instantiate the class by injecting a valid PDO database instance and setting your desired output localization language.

```php
require_once 'FormValidator.php';

// Assuming $db is your active PDO connection
$validator = new FormValidator($db, 'en');

```

### 2. Defining Form Rules

You can append multi-rule pipes onto input components fetched automatically via your global request scopes.

```php
// Rules are separated by a pipe character "|"
$validator->addRule('username', 'Username', 'required\vert{}alpha[uln_.]\vert{}min_len[4]\vert{}max_len[20]\vert{}is_unique[users,username]');$validator->addRule('email', 'Email Address', 'required|valid_email');
$validator->addRule('password', 'Password', 'required\vert{}min_len[6]');$validator->addRule('password_confirm', 'Password Confirmation', 'required|matches[password]');

// Run execution loops
if ($validator->exec()) {
    // Validation failed, fetch compiled localized errors
    $errors =$validator->getErrors();
    foreach ($errors as$error) {
        echo "<p class='error'>$error</p>";
    }
} else {
    // Process form safely...
    echo "Form validated successfully!";
}

```

### 3. Direct Value Validation

If you prefer validating arbitrary independent variables directly without reading from active post streams:

```php
$rawEmail = "user@invalid-domain";
$singleErrors = $validator->checkValid($rawEmail, 'Backup Email', 'valid_email');

if (!empty($singleErrors)) {
    print_r($singleErrors);
}

```

---

## Contributing

Contributions are welcome! If you identify functional bugs, edge-case validation limits within regular expression parameters, or wish to translate new baseline message dictionaries, please open an issue or submit a pull request.

## Support

For issues, troubleshooting documentation updates, or template rendering questions regarding W-PHP Form Validator, please check the GitHub issues tracker or visit [http://webkolog.net](http://webkolog.net).

## License

This project is open-source software licensed under the [MIT license](http://mit-license.org/).

