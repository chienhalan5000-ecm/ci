{{-- Each "ruleid" line must be found, each "ok" line must not. Checked by test_scan.py. This code never runs. --}}
{{-- ruleid: ecm-blade-raw-html --}}
<div>{!! $product->description !!}</div>
{{-- ruleid: ecm-blade-raw-html --}}
<div>{!!$name!!}</div>
{{-- ruleid: ecm-blade-raw-html --}}
<div>{!!
    $name
!!}</div>
{{-- ok: ecm-blade-raw-html --}}
<div>{{ $product->description }}</div>
{{-- ok: ecm-blade-raw-html --}}
@if (!$name) <p>{{ !$name }}</p> @endif
<div>{!! $icon !!}</div> {{-- nosemgrep: ecm-blade-raw-html - $icon is a constant of this repo --}}
{{-- ruleid: ecm-blade-raw-html --}}
<div>{!! $icon !!}</div> {{-- nosemgrep: ecm-ts-injection - names another rule --}}
