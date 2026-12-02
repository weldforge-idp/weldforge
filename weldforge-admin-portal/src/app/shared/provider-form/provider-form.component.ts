import { Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { ProviderDescriptor, ProviderField } from '../../core/services/tenant.service';

/**
 * Renders a provider configuration form entirely from a {@link ProviderDescriptor}
 * (WF-37). A new provider type adds fields on the server; this component draws
 * them with no change here, which is the whole point of the descriptor framework.
 *
 * <p>Two-way binds each field into the plain {@code model} object the parent owns,
 * so the parent reads the filled values straight off its draft on save.
 *
 * <p><strong>Autocomplete is load-bearing, not decoration.</strong> On
 * {@code sso.weldforge.org} — a host the admin's browser holds their own password
 * for — a text input followed by a {@code type=password} input is read by Chrome
 * as a sign-in form: it offers to save whatever is typed (a tenant's OAuth client
 * secret) as the admin's weldforge.org password, and rewrites the fields from the
 * account picker. This is the 2026-10-11 report. Chrome ignores
 * {@code autocomplete=off} on a password input but honours {@code new-password},
 * so secret fields use that and every other field uses {@code off}, each with a
 * non-credential {@code name}.
 */
@Component({
  selector: 'app-provider-form',
  standalone: true,
  imports: [CommonModule, FormsModule, MatFormFieldModule, MatInputModule, MatSelectModule, MatSlideToggleModule],
  template: `
    @if (descriptor) {
      <div class="wf-pf">
        @for (field of visibleFields(); track field.key) {
          @switch (field.kind) {
            @case ('boolean') {
              <div class="wf-pf-toggle">
                <mat-slide-toggle [(ngModel)]="model[field.key]" [ngModelOptions]="{ standalone: true }">
                  {{ field.label }}
                </mat-slide-toggle>
                @if (field.help) { <p class="wf-pf-help">{{ field.help }}</p> }
              </div>
            }
            @case ('select') {
              <mat-form-field appearance="outline" class="wf-pf-field">
                <mat-label>{{ field.label }}</mat-label>
                <mat-select [(ngModel)]="model[field.key]" [ngModelOptions]="{ standalone: true }"
                            [required]="field.required">
                  @for (opt of field.options ?? []; track opt) {
                    <mat-option [value]="opt">{{ opt }}</mat-option>
                  }
                </mat-select>
                @if (field.help) { <mat-hint>{{ field.help }}</mat-hint> }
              </mat-form-field>
            }
            @case ('textarea') {
              <mat-form-field appearance="outline" class="wf-pf-field">
                <mat-label>{{ field.label }}</mat-label>
                <textarea matInput rows="4" [(ngModel)]="model[field.key]"
                          [ngModelOptions]="{ standalone: true }" [required]="field.required"
                          [name]="nameFor(field)" autocomplete="off"></textarea>
                @if (field.help) { <mat-hint>{{ field.help }}</mat-hint> }
              </mat-form-field>
            }
            @case ('number') {
              <mat-form-field appearance="outline" class="wf-pf-field">
                <mat-label>{{ field.label }}</mat-label>
                <input matInput type="number" [(ngModel)]="model[field.key]"
                       [ngModelOptions]="{ standalone: true }" [required]="field.required"
                       [name]="nameFor(field)" autocomplete="off">
                @if (field.help) { <mat-hint>{{ field.help }}</mat-hint> }
              </mat-form-field>
            }
            @default {
              <mat-form-field appearance="outline" class="wf-pf-field">
                <mat-label>{{ field.label }}</mat-label>
                <input matInput [type]="field.secret ? 'password' : 'text'"
                       [(ngModel)]="model[field.key]" [ngModelOptions]="{ standalone: true }"
                       [required]="field.required" [attr.pattern]="field.pattern || null"
                       [name]="nameFor(field)"
                       [attr.autocomplete]="field.secret ? 'new-password' : 'off'"
                       [placeholder]="field.secret ? 'leave blank to keep existing' : ''">
                @if (field.help) { <mat-hint>{{ field.help }}</mat-hint> }
              </mat-form-field>
            }
          }
        }
      </div>
    }
  `,
  styles: [`
    .wf-pf { display: flex; flex-direction: column; gap: 4px; }
    .wf-pf-field { width: 100%; }
    .wf-pf-toggle { margin: 8px 0 12px; }
    .wf-pf-help { margin: 4px 0 0; font-size: 12px; opacity: 0.75; line-height: 1.4; }
  `]
})
export class ProviderFormComponent {
  /** The type whose form to draw. */
  @Input({ required: true }) descriptor!: ProviderDescriptor;

  /** The draft object the fields bind into; the parent owns and saves it. */
  @Input({ required: true }) model!: Record<string, any>;

  /** Extra values to evaluate {@code showWhen} against, over the descriptor's own type. */
  @Input() context: Record<string, unknown> = {};

  /**
   * The fields to show right now. A plain method, not a {@code computed()} — it
   * re-evaluates every change-detection pass, which is what we want in a zoneless
   * app where {@code model} is a plain object mutated by {@code [(ngModel)]}
   * (a computed over a non-signal field would memoise to its first value).
   */
  visibleFields(): ProviderField[] {
    return (this.descriptor?.fields ?? []).filter(f => this.visible(f));
  }

  visible(field: ProviderField): boolean {
    return !field.showWhen || this.evaluate(field.showWhen);
  }

  /** A non-credential, unique input name — see the autocomplete note on the class. */
  nameFor(field: ProviderField): string {
    return 'wf-pf-' + field.key;
  }

  /**
   * Evaluates the descriptor's {@code showWhen} grammar, which today is only
   * {@code key == value} / {@code key != value}. {@code type} resolves to the
   * descriptor's own type, so {@code type == microsoft} shows a field on the
   * Microsoft form and nowhere else.
   */
  private evaluate(expr: string): boolean {
    const ne = expr.includes('!=');
    const parts = expr.split(ne ? '!=' : '==');
    if (parts.length !== 2) return true;
    const lhs = parts[0].trim();
    const rhs = parts[1].trim().toLowerCase();
    const ctx: Record<string, unknown> = { type: this.descriptor?.type, ...this.model, ...this.context };
    const actual = String(ctx[lhs] ?? '').toLowerCase();
    return ne ? actual !== rhs : actual === rhs;
  }
}
