import { TestBed } from '@angular/core/testing';
import { describe, it, expect, beforeEach } from 'vitest';
import { ProviderFormComponent } from './provider-form.component';
import { ProviderDescriptor } from '../../core/services/tenant.service';

/** A Google-shaped descriptor: credentials, a secret, and a Google-only field. */
function googleDescriptor(): ProviderDescriptor {
  return {
    kind: 'social-sign-in',
    type: 'google',
    name: 'Google',
    capabilities: { assertsAmr: true, hostedDomain: true },
    verify: { supported: true, summary: 'x' },
    fields: [
      { key: 'clientId', label: 'Client ID', kind: 'text', secret: false, required: true },
      { key: 'clientSecret', label: 'Client secret', kind: 'text', secret: true, required: true },
      { key: 'enabled', label: 'Enabled', kind: 'boolean', secret: false, required: false },
      { key: 'requiredHd', label: 'Required hosted domain', kind: 'text', secret: false, required: false, showWhen: 'type == google' },
      { key: 'allowedTids', label: 'Allowed directory IDs', kind: 'text', secret: false, required: false, showWhen: 'type == microsoft' },
    ],
  };
}

describe('ProviderFormComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({ imports: [ProviderFormComponent] }).compileComponents();
  });

  function render(descriptor: ProviderDescriptor, model: Record<string, any> = {}) {
    const fixture = TestBed.createComponent(ProviderFormComponent);
    fixture.componentRef.setInput('descriptor', descriptor);
    fixture.componentRef.setInput('model', model);
    fixture.detectChanges();
    return fixture;
  }

  it('shows a field whose showWhen matches the descriptor type, and hides one that does not', () => {
    const el = render(googleDescriptor()).nativeElement as HTMLElement;
    const labels = [...el.querySelectorAll('mat-label')].map(l => l.textContent?.trim());
    expect(labels).toContain('Required hosted domain'); // type == google ✓
    expect(labels).not.toContain('Allowed directory IDs'); // type == microsoft ✗ on a google form
  });

  it('renders the secret field as a password input with autocomplete=new-password (the 2026-10-11 Chrome fix)', () => {
    const el = render(googleDescriptor()).nativeElement as HTMLElement;
    const inputs = [...el.querySelectorAll('input')] as HTMLInputElement[];
    const secret = inputs.find(i => i.getAttribute('type') === 'password');
    expect(secret, 'a password input for the client secret').toBeTruthy();
    expect(secret!.getAttribute('autocomplete')).toBe('new-password');
  });

  it('keeps every non-secret text input at autocomplete=off so Chrome does not treat the form as a login', () => {
    const el = render(googleDescriptor()).nativeElement as HTMLElement;
    const textInputs = [...el.querySelectorAll('input')]
      .filter(i => i.getAttribute('type') === 'text') as HTMLInputElement[];
    expect(textInputs.length).toBeGreaterThan(0);
    for (const i of textInputs) {
      expect(i.getAttribute('autocomplete'), `${i.getAttribute('name')} autocomplete`).toBe('off');
    }
  });

  it('two-way binds into the parent model object', () => {
    const model: Record<string, any> = { clientId: 'abc.apps.googleusercontent.com' };
    const el = render(googleDescriptor(), model).nativeElement as HTMLElement;
    const clientId = [...el.querySelectorAll('input')]
      .find(i => (i as HTMLInputElement).value === 'abc.apps.googleusercontent.com');
    expect(clientId, 'the clientId input reflects the model value').toBeTruthy();
  });
});
