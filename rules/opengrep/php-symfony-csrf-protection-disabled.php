<?php
// Annotated test file for php-symfony-csrf-protection-disabled. Deliberately vulnerable: do not run.

use Symfony\Component\Form\AbstractType;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\OptionsResolver\OptionsResolver;

class ProfileType extends AbstractType
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            'data_class' => Profile::class,
            // ruleid: php-symfony-csrf-protection-disabled
            'csrf_protection' => false,
        ]);
    }
}

class ProfileController
{
    public function edit()
    {
        // ruleid: php-symfony-csrf-protection-disabled
        $form = $this->createForm(ProfileType::class, null, ['csrf_protection' => false]);
        // ok: php-symfony-csrf-protection-disabled
        $other = $this->createForm(ProfileType::class, null, ['csrf_protection' => true]);
        // ok: php-symfony-csrf-protection-disabled
        $third = $this->createForm(ProfileType::class, null, ['csrf_token_id' => 'profile']);
        // ok: php-symfony-csrf-protection-disabled
        $search = $this->createForm(SearchType::class, null, ['csrf_protection' => false, 'method' => 'GET']);
        return [$form, $other, $third, $search];
    }
}

function buildOptions()
{
    // ruleid: php-symfony-csrf-protection-disabled
    return ['csrf_protection' => false];
}

class YearByUserForm extends AbstractType
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            // ok: php-symfony-csrf-protection-disabled
            'csrf_protection' => false,
            'method' => Request::METHOD_GET,
        ]);
    }
}

class TimesheetToolbarForm extends AbstractType
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        // ok: php-symfony-csrf-protection-disabled
        $resolver->setDefaults(['csrf_protection' => false]);
    }
}

class ProjectFilterType extends AbstractType
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        // ok: php-symfony-csrf-protection-disabled
        $resolver->setDefaults(['csrf_protection' => false]);
    }
}

class ApiFormExtension
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        // ok: php-symfony-csrf-protection-disabled
        $resolver->setDefaults(['csrf_protection' => false]);
    }
}

class SafeType extends AbstractType
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            'data_class' => Profile::class,
            // ok: php-symfony-csrf-protection-disabled
            'csrf_field_name' => '_token',
        ]);
    }
}

// ---- Adversarial cases ----
class Adv5SymfonyType extends AbstractType
{
  function adv5_cs1(OptionsResolver $resolver) {
    // ruleid: php-symfony-csrf-protection-disabled
    $resolver->setDefaults(['data_class' => Contact::class, 'csrf_protection' => false]); }
  function adv5_cs2(OptionsResolver $resolver) {
    // ok: php-symfony-csrf-protection-disabled
    $resolver->setDefaults(['data_class' => Contact::class, 'csrf_protection' => true]); }
  function adv5_cs3(OptionsResolver $resolver) {
    // ok: php-symfony-csrf-protection-disabled
    $resolver->setDefaults(['method' => 'GET', 'csrf_protection' => false]); }
}
